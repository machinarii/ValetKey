#!/usr/bin/python3 -I
"""Read service: one instance per vault (`--org local|infra`), on loopback behind the front door.

The front door strips the /local or /infra prefix and adds X-Broker-Peer. Callers are identified
by Tailscale machine name. Endpoints (design §5.2):

  GET  /value/<name>             [value.<name>] item, caller in nodes
  GET  /<project>/value/<ref>    [project.<project>] item (ref = name or name/notes)
  GET  /check?names=a,b/notes    {"a": "ok"|"missing"|"not-allowed"}: ok = that ref has a value
  GET  /backups/<name>           {"name": ..., "backups": ["YYYYMMDD", ...]} newest first, no values

A backup <name>-backup-YYYYMMDD-HHMMSS is readable by every caller that may read <name> (design §6.4).
  POST /refresh, GET /names      loopback only (X-Broker-Loopback secret), for valetkey-broker-entry
  *    /<route>/<path>           [api.<route>] forwarded through fnox's proxy with a placeholder,
                                 or straight to the service when the key is not one fixed header

One audit line per request; never values, bw output or query strings.
"""
import argparse
import base64
import hmac
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

if __package__:
    from .brokerlib import access_check, github, minted, oauth, provider, routes as routes_mod, sigv4
    from .brokerlib.bwclient import Bw, BwError, ItemCache, split_ref
    from .brokerlib.httpbase import BrokerHandler, BrokerServer
    from .brokerlib.identity import Whois, peer_ip
else:  # installed as a script next to brokerlib/
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from brokerlib import access_check, github, minted, oauth, provider, routes as routes_mod, sigv4
    from brokerlib.bwclient import Bw, BwError, ItemCache, split_ref
    from brokerlib.httpbase import BrokerHandler, BrokerServer
    from brokerlib.identity import Whois, peer_ip

MAX_BODY = 50 * 1024 * 1024
MAX_CHECK_NAMES = 500
RATE_PER_MINUTE = 300
# Under `fnox proxy run`, SSL_CERT_FILE names fnox's own CA. A connection that does not go through
# fnox (an OAuth route) must check the service against the system's CAs instead.
SYSTEM_CAS = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem") if os.path.exists(p)), None)
TOOLS_TTL = 600  # how long a server's list of read-only tools is trusted
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
# accept-encoding: the broker asks for plain replies so it can look for the key in them.
DROP_IN = HOP | {"authorization", "cookie", "x-api-key", "forwarded", "x-forwarded-for", "accept-encoding",
                 "x-broker-workloads", "x-broker-peer", "x-broker-loopback", "x-http-method-override", "x-http-method",
                 "x-method-override", "x-original-url", "x-rewrite-url"}
BW_ENV_KEYS = ("BW_SESSION", "BITWARDENCLI_APPDATA_DIR")
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
BACKUP_NAME_RE = re.compile(r"\A(?P<base>.+)-backup-(?P<date>[0-9]{8}(?:-[0-9]{6})?)\Z")  # older: date only


def no_twins(pairs):
    """JSON objects with a repeated key are refused: the broker and the service could each read
    a different one of the two values."""
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("repeated key")
    return d


MIN_HIDE = 8  # shorter values would also mask ordinary text


def secret_forms(value):
    """The ways a service can echo the key it was sent: as stored, in base64 (alone or as a Basic
    credential) and, for a key stored as a Basic credential, decoded. Longest first."""
    raw = value.encode()
    if len(raw) < MIN_HIDE:
        return []
    forms = {raw, base64.b64encode(raw), base64.b64encode(raw + b":"), base64.b64encode(b":" + raw)}
    try:
        plain = base64.b64decode(raw, validate=True)
        if plain.isascii() and plain.decode().isprintable():
            forms |= {plain, *plain.split(b":")}
    except ValueError:
        pass
    return sorted((f for f in forms if len(f) >= MIN_HIDE), key=len, reverse=True)


class Hider:
    """Masks a route's own key in the service's reply, in a stream, without delaying it.

    The mask has the key's length, so Content-Length stays true. Only bytes that could be the
    start of the key are held back until the next chunk shows whether they are.
    shortcut: exact forms only (see secret_forms); a key the service re-encodes (JSON or URL
    escapes, compression it was not asked for) passes. Upgrade if a route's service does that."""

    def __init__(self, *values):
        forms = {f for v in values if v for f in secret_forms(v)}
        self.forms = sorted(forms, key=len, reverse=True)
        self.held, self.hits = b"", 0

    def mask(self, data):
        for f in self.forms:
            if f in data:
                self.hits += 1
                data = data.replace(f, b"*" * len(f))
        return data

    def feed(self, data):
        data = self.mask(self.held + data)
        keep = max((k for f in self.forms for k in range(1, min(len(f), len(data) + 1))
                    if data.endswith(f[:k])), default=0)
        self.held = data[len(data) - keep:]
        return data[:len(data) - keep]


def placeholder(route):
    return f"fnox-ph-{route}-not-a-secret"


def held_keys(ctx, r):
    """The fixed values a route's read service places itself: {None: the route's key, header:
    another item's value}. A missing item shows as None. Raises BwError."""
    return {None: ctx["cache"].peek(r.item), **{h: ctx["cache"].peek(i) for h, i in r.also.items()}}


def direct_conn(ctx, r, timeout=600):
    """Straight to a route's service, checked against the route's own CA or the system's."""
    up = urllib.parse.urlsplit(r.upstream)
    if ctx["upstream_scheme"] == "http":  # tests only
        return http.client.HTTPConnection(up.hostname, up.port or 80, timeout=timeout)
    return http.client.HTTPSConnection(up.hostname, up.port or 443, timeout=timeout,
                                       context=ssl.create_default_context(cafile=r.ca or SYSTEM_CAS))


def upstream_conn(host, port):
    """HTTPS connection to host through fnox's proxy (HTTPS_PROXY), trusting fnox's CA."""
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))
    # fnox signs its proxy certificates without an Authority Key Identifier, which Python 3.13's
    # default VERIFY_X509_STRICT rejects. The chain to fnox's CA and the host name are still checked.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    conn = http.client.HTTPSConnection(proxy.hostname, proxy.port, timeout=600, context=ctx)
    headers = {}
    if proxy.username is not None:
        cred = f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}"
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
    conn.set_tunnel(host, port, headers=headers)
    return conn


class RateLimiter:
    """Token bucket per caller: `per_minute` capacity, refilled continuously."""

    def __init__(self, per_minute, clock):
        self.cap, self.rate, self.clock = float(per_minute), per_minute / 60.0, clock
        self._b = {}
        self._lock = threading.Lock()

    def take(self, who):
        now = self.clock()
        with self._lock:
            tokens, last = self._b.get(who, (self.cap, now))
            tokens = min(self.cap, tokens + (now - last) * self.rate)
            ok = tokens >= 1.0
            self._b[who] = (tokens - 1.0 if ok else tokens, now)
            return ok


def post_mark(entry_url, secret, kind, name, org):
    """Best-effort suspect/unsuspect notice to valetkey-broker-entry, in the background."""
    def send():
        req = urllib.request.Request(
            f"{entry_url.rstrip('/')}/v1/{kind}", method="POST",
            data=json.dumps({"name": name, "org": org}).encode(),
            headers={"Content-Type": "application/json", "X-Broker-Loopback": secret})
        try:
            NO_PROXY.open(req, timeout=2).close()
        except Exception:
            pass
    threading.Thread(target=send, daemon=True).start()


def plain_name(name):
    return routes_mod.NAME_RE.match(name) is not None


def base_name(name):
    """The item a backup name belongs to (`<base>-backup-YYYYMMDD-HHMMSS` -> base), else name itself."""
    m = BACKUP_NAME_RE.match(name)
    return m.group("base") if m else name


class Handler(BrokerHandler):
    def handle_any(self):
        ctx = self.server.ctx
        parts = urllib.parse.urlsplit(self.path)
        seg = parts.path.lstrip("/").split("/", 1)
        first, rest = seg[0], (seg[1] if len(seg) > 1 else "")

        if first in ("refresh", "names") and not rest:
            return self.loopback(first)
        binding = self.headers.get("X-Broker-Workloads")
        who = ctx["whois"].device(peer_ip(self))[0] if binding else ctx["whois"].machine(peer_ip(self))
        if binding and binding != "pass":
            candidate = ctx["routes"].api.get(first)
            if not candidate or binding != candidate.workload_binding(who):
                return self.deny(who, first, 403, "route changed")
        if not who:
            return self.deny(who, first, 403, "unknown caller")
        if first == "value":
            return self.value_route(who, rest)
        if first == "check" and not rest:
            return self.check(who, parts.query)
        if first == "backups":
            return self.backups(who, rest)
        routes = ctx["routes"]
        if first in routes.projects:
            return self.project_value(who, routes.projects[first], rest)
        if first in routes.api:
            return self.api(who, routes.api[first], "/" + rest, parts.query)
        return self.deny(who, first, 404, "not found")

    def handle_guarded(self):
        first = urllib.parse.urlsplit(self.path).path.lstrip("/").split("/", 1)[0]
        self.guarded(self.handle_any, "?", first)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_guarded

    def deny(self, who, route, status, msg, note=""):
        self.send_text(status, msg)
        self.audit(who, route, status, note)

    def sync_note(self, before, note=""):
        """note, plus "sync-failed" if a refresh during this request could not `bw sync`."""
        failed = self.server.ctx["cache"].sync_failures > before
        return " ".join(x for x in (note, "sync-failed" if failed else "") if x)

    # --- loopback (valetkey-broker-entry) ---

    def loopback(self, what):
        ctx = self.server.ctx
        given = self.headers.get("X-Broker-Loopback", "")
        if not hmac.compare_digest(given.encode(), ctx["loopback_secret"].encode()):
            return self.deny("loopback", what, 403, "not allowed")
        if what == "names" and self.command == "POST":
            try:
                names = ctx["cache"].synced_names()
            except (BwError, KeyError, TypeError, ValueError):
                return self.deny("loopback", what, 503, "inventory unavailable")
            self.send_json(200, {"names": names})
            return self.audit("loopback", what, 200)
        want = "POST" if what == "refresh" else "GET"
        if self.command != want:
            return self.deny("loopback", what, 405, "method not allowed")
        if what == "refresh":
            ctx["cache"].invalidate()
            self.send_empty(204)
            return self.audit("loopback", what, 204)
        before = ctx["cache"].sync_failures
        try:
            names = sorted(ctx["cache"].names())
            expires = ctx["cache"].expiries()
        except BwError:
            return self.deny("loopback", what, 503, "bw-error", self.sync_note(before, "bw-error"))
        self.send_json(200, {"names": names, "expires": expires})
        self.audit("loopback", what, 200, self.sync_note(before))

    # --- values ---

    def serve_value(self, who, route, ref):
        ctx = self.server.ctx
        # Final enforcement point: HTTP clients and modified shims cannot bypass this.
        routes = ctx["routes"]
        setup_token = route == f"value/{ref}" and routes.allows_claude_setup_token(who, ref)
        if not (routes.may_read_values(who) or setup_token):
            return self.deny(who, route, 403, "not allowed")
        if not ctx["limiter"].take(who):
            return self.deny(who, route, 429, "rate limited", "rate-limited")
        before = ctx["cache"].sync_failures
        try:
            val = ctx["cache"].get(ref)
        except BwError:
            return self.deny(who, route, 503, "bw-error", self.sync_note(before, "bw-error"))
        if val is None:
            return self.deny(who, route, 404, "not found", self.sync_note(before))
        self.send_bytes(200, val.encode(), "application/octet-stream")
        self.audit(who, route, 200, self.sync_note(before))

    def value_route(self, who, name):
        route = f"value/{name}"
        values = self.server.ctx["routes"].values
        v = values.get(name)
        if v:
            ref = v.item if who in v.nodes else None
        else:  # a backup of a route's item: <item>-backup-YYYYMMDD-HHMMSS, same nodes
            ref, m = None, BACKUP_NAME_RE.match(name)
            for r in values.values() if m else ():
                item, field = split_ref(r.item)
                if item == m.group("base") and who in r.nodes:
                    ref = name + ("/notes" if field == "notes" else "")
                    break
        if ref is None:
            return self.deny(who, route, 403, "not allowed")
        if self.command != "GET":
            return self.deny(who, route, 405, "method not allowed")
        self.serve_value(who, route, ref)

    def project_value(self, who, p, rest):
        if not rest.startswith("value/"):
            return self.deny(who, p.name, 404, "not found")
        ref = rest[len("value/"):]
        name, _ = split_ref(ref)
        if who not in p.nodes or not plain_name(name) or not routes_mod.match_item(base_name(name), p.items):
            return self.deny(who, p.name, 403, "not allowed")
        if self.command != "GET":
            return self.deny(who, p.name, 405, "method not allowed")
        self.serve_value(who, p.name, ref)

    # --- check ---

    def allowed(self, who, name):
        """May `who` read item `name` (or, for a backup name, the item it backs up)?"""
        routes = self.server.ctx["routes"]
        if not routes.may_read_values(who):
            return False
        base = base_name(name)
        if any(split_ref(v.item)[0] == base and who in v.nodes for v in routes.values.values()):
            return True
        return plain_name(name) and any(
            who in p.nodes and routes_mod.match_item(base, p.items) for p in routes.projects.values())

    # --- backups ---

    def backups(self, who, name):
        """Dates of the backups of an item the caller may read; names only, never values."""
        if not name or "/" in name or not self.allowed(who, name):
            return self.deny(who, "backups", 403, "not allowed")
        if self.command != "GET":
            return self.deny(who, "backups", 405, "method not allowed")
        before = self.server.ctx["cache"].sync_failures
        try:
            names = self.server.ctx["cache"].names()
        except BwError:
            return self.deny(who, "backups", 503, "bw-error", self.sync_note(before, "bw-error"))
        if name not in names:
            return self.deny(who, "backups", 404, "not found", self.sync_note(before))
        dates = sorted({m.group("date") for m in map(BACKUP_NAME_RE.match, names)
                        if m and m.group("base") == name}, reverse=True)
        self.send_json(200, {"name": name, "backups": dates})
        self.audit(who, "backups", 200, self.sync_note(before))

    def check(self, who, query):
        if self.command != "GET":
            return self.deny(who, "check", 405, "method not allowed")
        raw = urllib.parse.parse_qs(query).get("names", [""])[0]
        names = list(dict.fromkeys(n.strip() for n in raw.split(",") if n.strip()))
        if len(names) > MAX_CHECK_NAMES:
            return self.deny(who, "check", 413, "too many names")
        result = {}
        before = self.server.ctx["cache"].sync_failures
        routes = self.server.ctx["routes"]
        try:
            for n in names:  # n is a ref (name or name/notes), as the shim would fetch it
                api_allowed = any(n in (r.item, *r.also.values()) and r.allows(who, self.server.ctx["now"]())
                                  for r in routes.api.values())
                setup_token = routes.allows_claude_setup_token(who, n)
                if not (api_allowed or setup_token or self.allowed(who, split_ref(n)[0])):
                    result[n] = "not-allowed"
                elif any(r.infisical_report and r.item == n and r.allows(who, self.server.ctx["now"]())
                         for r in routes.api.values()):
                    result[n] = "external"
                else:
                    result[n] = "ok" if self.server.ctx["cache"].get(n) is not None else "missing"
        except BwError:
            return self.deny(who, "check", 503, "bw-error", self.sync_note(before, "bw-error"))
        self.send_json(200, result)
        self.audit(who, "check", 200, self.sync_note(before))

    # --- api routes (prototype forwarding through fnox proxy) ---

    def oauth_token(self, r):
        """The current access token of a route the owner signed in to, renewed first when it has
        run out. None: nobody signed in yet, or the sign-in can no longer be renewed."""
        ctx = self.server.ctx
        cache, name = ctx["cache"], split_ref(r.item)[0]
        try:
            for asked in (False, True):
                token, state = cache.peek(name), oauth.state_of(cache.peek(name + "/notes"))
                if not token or state is None:
                    return None
                if not oauth.due(state, ctx["now"]()):
                    return token
                if asked:
                    return None
                with ctx["renewing"]:  # one request asks; the others wait and find it renewed
                    state = oauth.state_of(cache.peek(name + "/notes"))
                    if state and oauth.due(state, ctx["now"]()):
                        req = urllib.request.Request(
                            ctx["entry_url"].rstrip("/") + "/v1/oauth-refresh", method="POST",
                            data=json.dumps({"name": name, "org": r.org}).encode(),
                            headers={"X-Broker-Loopback": ctx["loopback_secret"], "Content-Type": "application/json"})
                        try:  # valetkey-broker-entry holds the only vault account that can write
                            with NO_PROXY.open(req, timeout=120) as reply:
                                reply.read()
                        except Exception:
                            pass
                        cache.invalidate()
        except BwError:
            pass
        return None

    def read_only_tools(self, r):
        """Names the MCP server itself labels read-only. Empty when the list cannot be had."""
        ctx = self.server.ctx
        known = ctx["tools"].get(r.name)
        if known and ctx["clock"]() - known[0] < TOOLS_TTL:
            return known[1]
        listed = list_tools(ctx, r)
        if listed is None:
            return set()  # not remembered: the next call asks again
        names = {t["name"] for t in listed if t["group"] == "read"}
        ctx["tools"][r.name] = (ctx["clock"](), names)
        return names

    def tool_refused(self, who, r, body):
        """On a route limited to some MCP tools: answer a call to any other tool here. True if so."""
        try:
            msgs = json.loads(body, object_pairs_hook=no_twins)
        except (ValueError, RecursionError):
            msgs = None
        msgs = msgs if isinstance(msgs, list) else [msgs]
        if not all(isinstance(m, dict) for m in msgs):
            self.deny(who, r.name, 400, "this route takes MCP (JSON-RPC) requests only", "not JSON-RPC")
            return True
        allowed, pin = None, pinned(self.server.ctx, r.name)
        for m in msgs:
            if m.get("method") != "tools/call":
                continue
            if allowed is None and r.tools is not None:
                allowed = self.read_only_tools(r) if r.tools == "read-only" else set(r.tools)
            name = m["params"].get("name") if isinstance(m.get("params"), dict) else None
            new = pin is not None and name not in pin  # not on the list the owner approved for this server
            if isinstance(name, str) and not new and (allowed is None or name in allowed):
                continue
            shown = re.sub(r"[^\w.:/-]", "?", name if isinstance(name, str) else "")[:60]
            rid = m.get("id")
            why = ("is new on this server since the owner last approved its tools; it waits for the owner on the "
                   "broker's entry page")
            if len(msgs) > 1 or isinstance(rid, bool) or not isinstance(rid, (str, int, float)):
                self.deny(who, r.name, 403, "that tool " + why if new else
                          "the owner has not allowed that tool on this route", f"tool refused: {shown}")
            else:  # an MCP client shows the model a JSON-RPC error, not an HTTP one
                self.send_json(200, {"jsonrpc": "2.0", "id": rid, "error": {
                    "code": -32602, "message": f"ValetKey: the tool '{shown}' {why}" if new else
                    f"ValetKey: the owner has not allowed the tool '{shown}' on this route"
                    + (" (only tools its server labels read-only)" if r.tools == "read-only" else "")}})
                self.audit(who, r.name, 200, f"tool refused: {shown}")
            return True
        return False

    def api(self, who, r, rest, query):
        ctx = self.server.ctx
        route = r.name
        if who not in r.nodes:
            return self.deny(who, route, 403, "not allowed")
        if not r.allows(who, ctx["now"]()):
            return self.deny(who, route, 403, "the owner's approval of this route has ended; ask again with "
                             "valetkey-broker request-route or join-route", "approval ended")
        if self.command not in r.methods:
            return self.deny(who, route, 405, "method not allowed")
        if r.model:
            # Model grants have exact operations. Prefix grants would also allow
            # distinct provider products such as the Anthropic Message Batches API.
            if rest not in r.paths or query not in ("", "beta=true"):
                return self.deny(who, route, 403, "model endpoint not allowed")
        elif not routes_mod.api_path_allowed(rest, r.paths):
            return self.deny(who, route, 403, "path not allowed")
        body = self.read_body(16384 if r.github_repo else MAX_BODY)
        if body is None:
            self.close_connection = True
            return self.deny(who, route, 413, "body too large")
        if r.github_repo:
            def authorize(data, bundle):
                # Only operation identifiers go to the inbox. Never forward PR text.
                message = dict(peer=peer_ip(self), route=r.name, binding=r.workload_binding(who),
                               bundle=bundle)
                if bundle in ("merge", "release", "rerun"):
                    message.update({k: data[k] for k in ("number", "tag", "sha", "attempt") if k in data})
                req = urllib.request.Request(ctx["entry_url"].rstrip("/") + "/v1/github-authorize",
                    data=json.dumps(message).encode(), headers={"X-Broker-Loopback": ctx["loopback_secret"],
                                                               "Content-Type": "application/json"})
                try:
                    with NO_PROXY.open(req, timeout=10) as response:
                        return json.loads(response.read(4096))
                except urllib.error.HTTPError as exc:
                    if exc.code == 403:
                        return {"state": "denied"}
                    raise
            try:
                return github.serve(self, who, r, rest, query, body, direct_conn, authorize)
            except (BwError, minted.Refused):
                return self.deny(who, route, 503, "GitHub App authentication unavailable")
        if r.infisical_report:
            return provider.report(self, who, r, rest, query, body, direct_conn)
        if (r.tools is not None or pinned(ctx, r.name) is not None) and body and self.tool_refused(who, r, body):
            return
        token = self.oauth_token(r) if r.oauth else None
        if r.oauth and token is None:
            return self.deny(who, route, 401, "the owner is not signed in to this service, or the sign-in can no "
                             f"longer be renewed; ask with: valetkey-broker request {split_ref(r.item)[0]} --org {r.org} "
                             "--oauth <the service's address> (add --replace to sign in again)", "sign-in needed")
        aws, aws_key = sigv4.scope(r.auth), None
        if aws:  # the stored key only fetches the route's role; the request is signed as that role
            try:
                aws_key = ctx["aws"].creds(r.name, r.auth, ctx["cache"].peek(r.item))
            except BwError:
                return self.deny(who, route, 503, "bw-error", "bw-error")
            except ValueError:
                return self.deny(who, route, 502, "the stored item is missing or is not a signing key in the form "
                                 "<access key ID>:<secret access key>; ask the owner to replace it", "bad key form")
            except sigv4.Refused as e:
                if e.bad_key:
                    post_mark(ctx["entry_url"], ctx["loopback_secret"], "suspect", split_ref(r.item)[0], r.org)
                return self.deny(who, route, 502, f"AWS did not give this route its role ({e.code or 'no reason given'}); "
                                 + ("it refused the stored key: ask the owner to replace it" if e.bad_key else
                                    "the owner must let the stored key's user assume that role"), "role refused")
            except (OSError, http.client.HTTPException):
                return self.deny(who, route, 502, "could not reach AWS for this route's role", "role unavailable")
        mint = minted.scope(r.auth)
        if mint:  # the stored item only fetches a short-lived token; that token is what is sent
            try:
                token = ctx["minted"].token(r.name, r.auth, ctx["cache"].peek(r.item))
            except BwError:
                return self.deny(who, route, 503, "bw-error", "bw-error")
            except ValueError as e:
                return self.deny(who, route, 502, f"the stored item is missing or is {e}; ask the owner to "
                                 "replace it", "bad key form")
            except minted.Refused as e:
                if e.bad_key:
                    post_mark(ctx["entry_url"], ctx["loopback_secret"], "suspect", split_ref(r.item)[0], r.org)
                return self.deny(who, route, 502, f"the token service gave this route no token ({e.code}); "
                                 + ("it refused the stored item: ask the owner to replace it" if e.bad_key else
                                    "the owner must check what the stored item is allowed to do"), "token refused")
            except (OSError, http.client.HTTPException):
                return self.deny(who, route, 502, "could not reach the token service for this route",
                                 "token unavailable")
        held = {}
        if r.direct and not r.oauth and not aws and not mint:  # fixed values that fnox cannot place
            try:
                held = held_keys(ctx, r)
            except BwError:
                return self.deny(who, route, 503, "bw-error", "bw-error")
            lost = [split_ref(i)[0] for h, i in ((None, r.item), *r.also.items()) if held[h] is None]
            if lost:
                return self.deny(who, route, 502, f"this route's key {lost[0]} is not stored; ask the owner with: "
                                 f"valetkey-broker request {lost[0]} --org {r.org}", "key missing")

        up = urllib.parse.urlsplit(r.upstream)
        if r.model:
            allowed = {"content-type", "content-encoding", "accept", "anthropic-version", "anthropic-beta"}
            headers = {k: v for k, v in self.headers.items() if k.lower() in allowed}
        else:
            headers = {k: v for k, v in self.headers.items() if k.lower() not in DROP_IN | r.own}
        headers["Host"] = up.netloc
        if aws:
            target, headers = sigv4.sign(self.command, up.hostname, rest, query, headers, body, *aws_key[:2], *aws,
                                         now=ctx["now"](), token=aws_key[2])
        else:
            try:
                target, headers = r.place(token or held.get(None) or placeholder(route), rest, query, headers)
            except ValueError:
                return self.deny(who, route, 502, "the stored key cannot be part of an address; ask the owner "
                                 "to replace it", "bad key form")
            headers.update({h: held[h] for h in r.also})
        try:
            if r.direct or ctx["upstream_scheme"] == "http":  # http: tests only, no proxy
                conn = direct_conn(ctx, r)
            else:
                conn = upstream_conn(up.hostname, up.port or 443)
            conn.request(self.command, target, body=body or None, headers=headers)
            resp = conn.getresponse()
        except Exception as e:
            return self.deny(who, route, 502, f"upstream error: {type(e).__name__}")

        if r.model and 300 <= resp.status < 400:
            conn.close()
            return self.deny(who, route, 502, "unexpected model provider redirect")
        item = split_ref(r.item)[0]
        # An AWS route's refusal says nothing about the stored key: the role did not allow the action.
        # The same goes for a token the broker fetched: the token service accepted the stored item.
        if resp.status in (401, 403) and not aws and not mint:
            post_mark(ctx["entry_url"], ctx["loopback_secret"], "suspect", item, r.org)
        elif 200 <= resp.status < 300:
            post_mark(ctx["entry_url"], ctx["loopback_secret"], "unsuspect", item, r.org)

        if r.model and resp.status >= 400:
            # Providers can quote a rejected credential in error text.
            conn.close()
            return self.deny(who, route, resp.status, "model provider rejected the request")
        note = ""
        try:
            hide = (Hider(aws_key[1]) if aws else Hider(token) if token else
                    # a key sent in the address can come back escaped
                    Hider(*held.values(), *(urllib.parse.quote(v, safe="") for v in held.values())) if held else
                    Hider(ctx["cache"].peek(r.item)))
        except BwError:
            hide, note = Hider(None), "reply not checked: vault unavailable"
        if resp.getheader("Content-Encoding", "identity").lower() != "identity":
            hide, note = Hider(None), "reply not checked: encoded"
        self.send_response(resp.status, None if r.model else resp.reason)
        for k, v in resp.getheaders():
            if r.model and k.lower() not in {"content-type", "content-encoding"}:
                continue
            if k.lower() not in HOP | {"cache-control"}:
                self.send_header(k, hide.mask(v.encode("latin-1")).decode("latin-1"))
        self.send_header("Cache-Control", "no-store")
        length = resp.getheader("Content-Length")
        chunked = length is None and self.command != "HEAD" and resp.status not in (204, 304)
        if length is not None:
            self.send_header("Content-Length", length)
        elif chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            more = True
            while more:  # stream (server-sent events stay live)
                chunk = resp.read1(65536)
                more = bool(chunk)
                chunk = hide.feed(chunk) if more else hide.held
                if chunk:  # an empty chunk would end a chunked reply
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
                    self.wfile.flush()
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        finally:
            conn.close()
        self.audit(who, route, resp.status, "key hidden in reply" if hide.hits else note)


def read_env_file(path):
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v
    return env


def parse_args(argv):
    ap = argparse.ArgumentParser(prog="broker_read.py")
    ap.add_argument("--org", required=True, choices=routes_mod.ORGS)
    ap.add_argument("--routes", required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--org-ids", required=True)
    ap.add_argument("--loopback-secret-file", required=True)
    ap.add_argument("--entry-url", required=True)
    ap.add_argument("--bw-env-file")
    ap.add_argument("--upstream-scheme", choices=("https", "http"), default="https")
    ap.add_argument("--bind", default="127.0.0.1")
    return ap.parse_args(argv)


def build_server(args, **overrides):
    """Configured, not yet serving. Overrides (tests): whois, clock, audit_out, bw."""
    if not isinstance(args, argparse.Namespace):
        args = parse_args(args)
    routes = routes_mod.load_routes(args.routes).for_org(args.org)
    with open(args.org_ids) as f:
        ids = json.load(f)
    with open(args.loopback_secret_file) as f:
        secret = f.read().strip()
    if not secret:
        raise SystemExit("loopback secret file is empty")
    if args.bw_env_file:
        bw_env = read_env_file(args.bw_env_file)
    else:
        bw_env = {k: os.environ[k] for k in BW_ENV_KEYS if k in os.environ}
    clock = overrides.pop("clock", time.monotonic)
    bw = overrides.pop("bw", None) or Bw(env=bw_env)
    ctx = {
        "org": args.org,
        "routes": routes,
        "cache": ItemCache(bw, ids["org_id"], list(ids["collections"].values()), clock=clock),
        "whois": overrides.pop("whois", None) or Whois(),
        "limiter": RateLimiter(RATE_PER_MINUTE, clock),
        "clock": clock,
        "renewing": threading.Lock(),
        "tools": {},  # route -> (when asked, the tools its server labels read-only)
        "pins": os.path.join(os.path.dirname(os.path.abspath(args.routes)), "approved-routes.d"),
        "aws": sigv4.Roles(lambda host: http.client.HTTPSConnection(  # AWS's token service, for AWS routes
            host, 443, timeout=access_check.TIMEOUT, context=ssl.create_default_context(cafile=SYSTEM_CAS))),
        "minted": minted.Tokens(lambda host: http.client.HTTPSConnection(  # the other token services
            host, 443, timeout=access_check.TIMEOUT, context=ssl.create_default_context(cafile=SYSTEM_CAS))),
        "now": time.time,  # approvals end by the calendar, not by this service's uptime
        "loopback_secret": secret,
        "entry_url": args.entry_url,
        "upstream_scheme": args.upstream_scheme,
    }
    ctx["provider"] = provider.configured(args.org, routes, SYSTEM_CAS, ctx["cache"])
    ctx.update(overrides)
    return BrokerServer((args.bind, args.port), Handler, ctx)


def pinned(ctx, name):
    """The tool names the owner approved for this route's MCP server, or None if the owner never
    approved a list. Read when asked, so an approval needs no restart."""
    try:
        with open(os.path.join(ctx["pins"], name + ".tools"), "rb") as f:
            return set(json.load(f)["tools"])
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return set()  # a damaged approval allows no tool, rather than every tool


def list_tools(ctx, r):
    """The tools the route's MCP server lists now, as access_check describes them, asked the way a
    forwarded call goes (fnox swaps the placeholder for the key). None when the list cannot be had."""
    up = urllib.parse.urlsplit(r.upstream)
    if r.infisical_report or r.github_repo:
        return None
    aws, held = None, {None: placeholder(r.name)}
    try:
        if sigv4.scope(r.auth):  # nothing for fnox to swap: the list is asked signed, as the route's role
            aws = ctx["aws"].creds(r.name, r.auth, ctx["cache"].peek(r.item))[:3]
        elif minted.scope(r.auth):
            held = {None: ctx["minted"].token(r.name, r.auth, ctx["cache"].peek(r.item))}
        elif r.direct:
            held = held_keys(ctx, r)
            if None in held.values():
                return None
    except (BwError, ValueError, sigv4.Refused, minted.Refused, OSError, http.client.HTTPException):
        return None

    def connect(host):
        if r.direct or ctx["upstream_scheme"] == "http":
            return direct_conn(ctx, r, access_check.TIMEOUT)
        conn = upstream_conn(host, up.port or 443)
        conn.timeout = access_check.TIMEOUT
        return conn
    path = next((p for p in r.paths if access_check.looks_like_mcp(r, p)), r.paths[0])
    try:
        return access_check.Session(r, path, held[None], connect, aws,
                                    {h: held[h] for h in r.also}).tools()["tools"]
    except (access_check.Refused, access_check.NotMcp, OSError, http.client.HTTPException, ValueError):
        return None


def report_tools(ctx):
    """Tell valetkey-broker-entry which tools each MCP route's server lists now. The approval worker
    compares that with the list the owner approved and asks the owner about a difference."""
    for r in list(ctx["routes"].api.values()):
        # shortcut: a sign-in (OAuth) route is not listed here, its token is fetched per request; add when needed
        if r.model or r.oauth or "POST" not in r.methods or not any(
                access_check.looks_like_mcp(r, p) for p in r.paths):
            continue
        listed = list_tools(ctx, r)
        if listed is None:
            continue
        req = urllib.request.Request(
            ctx["entry_url"].rstrip("/") + "/v1/mcp-tools", method="POST",
            data=json.dumps({"route": r.name, "org": r.org, "tools": {t["name"]: t["group"] for t in listed}}).encode(),
            headers={"X-Broker-Loopback": ctx["loopback_secret"], "Content-Type": "application/json"})
        try:
            NO_PROXY.open(req, timeout=20).close()
        except Exception:
            pass  # tomorrow's look tries again


def watch_tools(ctx, sleep=time.sleep):
    sleep(300)  # after start, once the other services are up
    while True:
        try:
            report_tools(ctx)
        except Exception as e:
            print(f"tool lists not checked: {type(e).__name__}", flush=True)
        sleep(86400)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    srv = build_server(args)
    threading.Thread(target=watch_tools, args=(srv.ctx,), daemon=True).start()
    r = srv.ctx["routes"]
    host, port = srv.server_address[:2]
    print(f"valetkey-broker-{args.org} listening on {host}:{port}: {len(r.api)} api, {len(r.values)} value, "
          f"{len(r.projects)} project routes", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
