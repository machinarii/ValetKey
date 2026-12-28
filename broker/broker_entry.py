#!/usr/bin/python3 -I
"""Entry service: agents request credentials by name, the owner enters values (design §6).

Runs as valetkey-broker-entry on loopback behind the front door, which strips /entry and adds
X-Broker-Peer. Endpoints:

  POST /v1/requests, GET /v1/requests/<id>        any machine known to whois (no other
                                                  item's name: near_duplicate is only true)
  POST /v1/requests/if-missing                   require a successful inventory sync
  GET  /v1/requests?status=pending                approver devices (entry.toml owner_nodes)
  POST /v1/requests/<id>/value, POST /v1/replace  approver devices
  GET  /, POST /submit, POST /replace             approver devices, the web page
  POST /v1/suspect, POST /v1/unsuspect            loopback secret (read services)

The vault is unlocked only for one write and locked again on every path. Values never reach
the state file, a response, an exception or an audit line.
"""
import argparse
import base64
import contextlib
import datetime
import hashlib
import hmac
import html
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_COLLECTIONS = {"local": "local-broker-collection", "infra": "infra-broker-collection"}

if __package__:
    from .brokerlib import name_cleanup, material, access_check, approval_rpc, console, inbox, minted, oauth, sigv4
    from .brokerlib import connections, home, workload_page, settings_page
    from .brokerlib import routes as routes_mod
    from .brokerlib.bwclient import Bw, BwError, value_of
    from .brokerlib.httpbase import BrokerHandler, BrokerServer
    from .brokerlib.identity import Whois, peer_ip
    from .brokerlib.requests_store import RequestsStore, EXPIRE_AFTER, expired_items, renewals
    from .broker_read import read_env_file
else:  # installed as a script next to brokerlib/
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from brokerlib import name_cleanup, material, access_check, approval_rpc, console, inbox, minted, oauth, sigv4
    from brokerlib import connections, home, workload_page, settings_page
    from brokerlib import routes as routes_mod
    from brokerlib.bwclient import Bw, BwError, value_of
    from brokerlib.httpbase import BrokerHandler, BrokerServer
    from brokerlib.identity import Whois, peer_ip
    from brokerlib.requests_store import RequestsStore, EXPIRE_AFTER, expired_items, renewals
    from broker_read import read_env_file

MAX_JSON = 64 * 1024
MAX_FORM = 128 * 1024
MAX_PURPOSE = 500
MAX_RESULT = 300
MAX_PENDING_PER_NODE = 20  # any tailnet machine may ask; one must not flood the owner's page
FIELDS = ("password", "notes")
PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "entry-page.html")
REQ_PATH = re.compile(r"^/v1/requests/(r_[a-z2-7]{10})(/value)?$")
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
OUTCOME_STATUS = {"stored": 200, "replaced": 200, "verify-failed": 502, "bw-error": 503}


def validate(name, org, project, field):
    """One-line reason a request is invalid, or None."""
    if org not in routes_mod.ORGS:
        return "org must be local or infra"
    if field not in FIELDS:
        return "field must be password or notes"
    if project is not None and not (isinstance(project, str) and routes_mod.NAME_RE.match(project)):
        return "project must be lowercase kebab-case"
    if not isinstance(name, str) or not routes_mod.NAME_RE.match(name):
        return "name must be lowercase kebab-case"
    if routes_mod.BACKUP_RE.search(name):
        return "name is reserved"
    if project is not None and not routes_mod.PROJECT_NAME_RE.match(name):
        return "project names end in -dev, -qa or -prod"
    return None


def one_segment_apart(a, b):
    """True if b is a with exactly one '-segment' added or removed (at any position)."""
    sa, sb = a.split("-"), b.split("-")
    if len(sa) < len(sb):
        sa, sb = sb, sa
    if len(sa) != len(sb) + 1:
        return False
    return any(sa[:i] + sa[i + 1:] == sb for i in range(len(sa)))


def marked(name, other):
    """`name` escaped, with the '-segment' it has and `other` lacks in a <mark> (names one segment apart)."""
    sa, sb = name.split("-"), other.split("-")
    i = next((i for i in range(len(sa)) if sa[:i] + sa[i + 1:] == sb), None)
    parts = [html.escape(x) for x in sa]
    if i is not None:
        parts[i] = f'<mark class="diff">{parts[i]}</mark>'
    return "-".join(parts)


def near_duplicate(name, names):
    return next((n for n in sorted(names) if n != name and one_segment_apart(name, n)), None)


def default_expiry(now):
    """One year after the day of `now`, YYYY-MM-DD; 29 February becomes 28 February."""
    d = datetime.date.fromtimestamp(now)
    return (d.replace(year=d.year + 1) if (d.month, d.day) != (2, 29)
            else d.replace(year=d.year + 1, day=28)).isoformat()


def check_expiry(text, now):
    """(YYYY-MM-DD or None, error or None). Empty or absent: the key does not expire."""
    if text is None or text == "":
        return None, None
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return None, "expiration date must be YYYY-MM-DD"
    try:
        day = datetime.date.fromisoformat(text)
    except ValueError:
        return None, "expiration date is not a real date"
    if day <= datetime.date.fromtimestamp(now):
        return None, "expiration date must be after today"
    return text, None


def normalise(value):
    value = value.replace("\r\n", "\n")
    return value[:-1] if value.endswith("\n") else value


def outcome(result):
    """Short audit word for a result text."""
    first = result.split(" ", 1)[0]
    if first in OUTCOME_STATUS or first == "exists":
        return first
    return "no-collection" if result.startswith("no collection") else "refused"


def digest(text):
    return hashlib.sha256(text.encode()).digest()


class Entry:
    """Request creation and the per-submission vault write."""

    def __init__(self, store, org_ids, urls, secret, unlock_file, bw_env, clock):
        self.store, self.org_ids, self.urls, self.secret = store, org_ids, urls, secret
        self.unlock_file, self.bw_env, self.clock = unlock_file, bw_env, clock
        self.write_lock = threading.Lock()
        self.inventory_checks = []
        self.generation = {}
        self.generation_lock = threading.Lock()
        self.oauth = oauth.Client()

    def _loopback(self, org, path, method):
        req = urllib.request.Request(self.urls[org].rstrip("/") + path, method=method,
                                     headers={"X-Broker-Loopback": self.secret})
        with NO_PROXY.open(req, timeout=10 if path == "/names" and method == "POST" else 2) as r:
            return r.read()

    def vault(self, org):
        """(item names, {name: expiry date}) as the read service of org has them, or None if it
        cannot be asked."""
        try:
            reply = json.loads(self._loopback(org, "/names", "GET"))
            names = [n for n in reply["names"] if isinstance(n, str)]
            dates = reply.get("expires") if isinstance(reply.get("expires"), dict) else {}
            # A pre-existing leaf may lack vault expiry metadata. Use the date
            # verified when its matching key was added, without editing the leaf.
            dates = {n: d for n, d in dates.items() if isinstance(d, str)}
            for name, expiry in self.store.certificate_dates(org).items():
                if name in names:
                    dates.setdefault(name, expiry)
            return names, dates
        except Exception:
            return None

    def names(self, org):
        """Item names the read service of org serves, or None if it cannot be asked."""
        found = self.vault(org)
        return found[0] if found else None

    def refresh(self, org):
        try:
            self._loopback(org, "/refresh", "POST")
        except Exception:
            pass

    def if_missing(self, name, org, project, field, purpose, requester, kind="", profile=None):
        """Never infer absence from failed authorization, stale data or unavailable names."""
        err = validate(name, org, project, field)
        if err:
            return 400, err
        if kind and (kind not in material.KINDS or field != "notes" or project):
            return 400, "typed credentials require multiline entry without a project"
        parts = material.components(name, kind)
        # Serialize the inventory check with owner writes and other conditional requests.
        if not self.write_lock.acquire(blocking=False):
            return 503, "inventory busy"
        try:
            # Bound forced syncs even when the caller keeps asking for existing items.
            now = time.monotonic()
            self.inventory_checks = [(at, who) for at, who in self.inventory_checks if now - at < 60]
            if sum(who == requester for _, who in self.inventory_checks) >= MAX_PENDING_PER_NODE:
                return 429, "too many inventory checks from this machine"
            self.inventory_checks.append((now, requester))
            try:
                names = json.loads(self._loopback(org, "/names", "POST"))["names"]
                if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                    return 503, "inventory unavailable"
            except (KeyError, TypeError, ValueError, OSError, http.client.HTTPException):
                return 503, "inventory unavailable"
            missing = [role for role, item in parts.items() if item not in names]
            if not missing:
                return 200, None
            extra = {"kind": kind, "missing": missing} if kind else {}
            if profile:
                extra["ssh_profile"] = profile
            for r in self.store.entry_conflicts(org, parts.values()):
                if r.status == "removed":
                    return 409, "owner removed the entry request"
                if (r.name == name and r.requester == requester and r.field == field and r.project == project
                        and r.flags.get("kind", "") == kind and r.flags.get("ssh_profile") == profile
                        and (not kind or r.flags.get("missing") == missing)
                        and not (r.replace or r.encode or r.oauth)):
                    return 200, r
                return 409, "another entry request is pending"
            return self.create(name, org, project, field, purpose, False, requester, names=names, extra=extra)
        finally:
            self.write_lock.release()

    def create(self, name, org, project, field, purpose, replace, requester="", encode="", sign_in="", *, names=None, extra=None):
        """(http status, request dict | reason)."""
        err = validate(name, org, project, field)
        if err:
            return 400, err
        if encode not in ("", "basic", "basic-pair") or (encode and field != "password"):
            return 400, "encode must be basic or basic-pair, for a single-line key"
        if sign_in:
            err = "a sign-in stores a single token, as it is" if (encode or field != "password") else \
                self.oauth.resource_problem(sign_in)
            if err:
                return 400, err
        flags = dict(extra or {})
        if names is None:
            names = self.names(org)
        if names is None:
            flags["names_unavailable"] = True
        else:
            if name in names and not replace and not flags.get("missing"):
                return 409, "exists"
            other = near_duplicate(name, [n for n in names if n not in material.components(
                name, flags.get("kind")).values()])
            if other:
                flags["near_duplicate"] = other
        r = self.store.create(name, org, project, field, purpose, replace, flags=flags,
                              requester=requester, limit=MAX_PENDING_PER_NODE, encode=encode, oauth=sign_in)
        if r is None:
            return 429, "too many pending requests from this machine"
        return 201, r

    def replace_request(self, name, org):
        """Pending replace request for name in org, reusing an open one. (status, request)."""
        err = validate(name, org, None, "password")
        if err:
            return 400, err
        for r in self.store.pending():
            if r.name == name and r.org == org and r.replace:
                return 200, r
        suspect = (name, org) in self.store.suspects()
        purpose = "replace: broker saw 401/403 upstream" if suspect else "replace: requested by owner"
        return 201, self.store.create(name, org, None, "password", purpose, True)

    def remove_item(self, name, org, routes_path):
        """Move a stored item that no route uses to the vault's trash. Returns the result text."""
        if validate(name, org, None, "password"):
            return "nothing removed: not an item name"
        try:
            used = name_cleanup.routes_using(routes_mod.load_routes(routes_path), name, org)
        except (OSError, ValueError, routes_mod.RoutesError):
            return "nothing removed: the routes could not be read"
        if used:  # a route without its key fails every call
            return f"{name} not removed: route {', '.join(used)} uses it; remove the route first"
        with self.write_lock:
            session, result = None, "bw-error"
            try:
                session = Bw(env=self.bw_env).unlock(self.unlock_file)
                bw = Bw(env={**self.bw_env, "BW_SESSION": session})
                bw.sync()
                found = [i for i in bw.list_items(self.org_ids[org]["org_id"]) if i.get("name") == name]
                if len(found) != 1:
                    result = f"{name} not removed: " + ("no such item" if not found else "more than one item has that name")
                else:
                    bw.delete_item(found[0]["id"])
                    result = f"{name} moved to the vault's trash; restore it there if you need it back"
            except Exception:
                pass
            finally:
                lock_env = dict(self.bw_env, **({"BW_SESSION": session} if session else {}))
                session = None
                try:
                    Bw(env=lock_env).lock()
                except BwError:
                    pass
        if result.startswith(f"{name} moved"):
            self.store.mark_suspect(name, org, False)
            self.refresh(org)
        return result

    def collection(self, req):
        """(collection id, None) or (None, reason)."""
        block = self.org_ids[req.org]
        cols = block["collections"]
        # org.json names the org's top-level collection (vault.env LOCAL_/INFRA_COLLECTION);
        # files written before that field existed use the default names.
        parent = block.get("collection") or DEFAULT_COLLECTIONS[req.org]
        if req.org == "infra" and req.project:
            key = f"{parent}/{req.project}"
        else:
            key = parent
        if key not in cols:
            return None, (f"no collection for project {req.project}" if req.project
                          else f"no collection {key}")
        return cols[key], None

    @contextlib.contextmanager
    def _sign_in(self, name, org):
        """(the unlocked vault, the item's sign-in state or None, the item); locked again after."""
        session = None
        try:
            session = Bw(env=self.bw_env).unlock(self.unlock_file)
            bw = Bw(env={**self.bw_env, "BW_SESSION": session})
            bw.sync()
            item = next((i for i in bw.list_items(self.org_ids[org]["org_id"]) if i.get("name") == name), None)
            yield bw, oauth.state_of(item.get("notes")) if item else None, item
        finally:
            try:
                Bw(env=dict(self.bw_env, **({"BW_SESSION": session} if session else {}))).lock()
            except BwError:
                pass

    def oauth_app(self, name, org, resource):
        """The owner's own app kept with the stored sign-in to the same service, so signing in
        again needs no typing. None when there is none, or the vault cannot be read."""
        with self.write_lock:
            try:
                with self._sign_in(name, org) as (_, state, _item):
                    if state and state.get("own") and state.get("resource") == resource:
                        return {k: state.get(k) or "" for k in ("client_id", "client_secret", "scope")}
            except Exception:
                pass
        return None

    def oauth_refresh(self, name, org):
        """Renew an OAuth item's token in place, for the read service. Returns "ok", "fresh"
        (someone renewed it already) or why it could not be done; never token text."""
        with self.write_lock:
            result = "bw-error"
            try:
                with self._sign_in(name, org) as (bw, state, item):
                    if state is None:
                        result = "not a sign-in"
                    elif not oauth.due(state, self.clock()):
                        result = "fresh"
                    else:
                        token, state = self.oauth.refresh(state, self.clock())
                        bw.set_item(item["id"], token, json.dumps(state))
                        token, result = None, "ok"
            except oauth.Failed as exc:
                result = str(exc)
            except Exception:
                pass
        if result in ("ok", "fresh"):
            self.refresh(org)
        elif result != "bw-error":  # shown on the entry page: the owner signs in again
            self.store.mark_suspect(name, org, True)
        return result

    def store_value(self, req, value, expires=None, notes=None, *, fields=None, info=None):
        """Write value for req and return the result text. Locks the vault on every path."""
        value = normalise(value)
        with self.write_lock:
            # Re-check under the lock: a second submission of the same request (double tap,
            # two devices) must not run another write, which for a replace would overwrite
            # the backup holding the original value.
            current = self.store.get(req.id)
            if current is None or current.status != "pending":
                return f"request is {current.status if current else 'unknown'}"
            req = current
            err = validate(req.name, req.org, req.project, req.field)
            col, cerr = self.collection(req) if not err else (None, None)
            if err or cerr:
                self.store.set_status(req.id, "pending", err or cerr)
                return err or cerr
            if req.encode == "basic":  # HTTP Basic with the key as user name and no password
                value = base64.b64encode((value + ":").encode()).decode()
            elif req.encode == "basic-pair":  # HTTP Basic with a user name and a password
                if not value.partition(":")[2]:  # the name may be empty: Azure DevOps takes :token
                    return "enter the user name, a colon and the password, as in name:password"
                value = base64.b64encode(value.encode()).decode()
            # Date and time: a second replace on the same day keeps its own backup.
            backup = f"{req.name}-backup-{time.strftime('%Y%m%d-%H%M%S', time.localtime(self.clock()))}"
            session = None
            try:
                session = Bw(env=self.bw_env).unlock(self.unlock_file)
                bw = Bw(env={**self.bw_env, "BW_SESSION": session})
                if req.flags.get("kind") in material.CERTS:
                    org = self.org_ids[req.org]["org_id"]
                    bw.sync()
                    result, status = material.store_certificate(bw, req, org, col, bw.list_items(org), fields, info)
                else:
                    result, status = self._write(bw, req, value, col, backup, expires, notes)
            except material.Invalid as exc:
                result, status = str(exc), "pending"
            except Exception:  # BwError or anything unexpected: _write has undone what it could
                result, status = "bw-error", "pending"
            finally:
                lock_env = dict(self.bw_env, **({"BW_SESSION": session} if session else {}))
                session = None
                try:
                    Bw(env=lock_env).lock()
                except BwError:
                    pass
            self.store.set_status(req.id, status, result)  # before the next waiter re-checks
        if status in ("stored", "replaced"):
            self.store.mark_suspect(req.name, req.org, False)
            self.refresh(req.org)
        return result

    def _write(self, bw, req, value, col, backup, expires=None, notes=None):
        org_id = self.org_ids[req.org]["org_id"]
        bw.sync()
        items = bw.list_items(org_id)
        existing = next((i for i in items if i.get("name") == req.name), None)
        renamed = None
        if existing:
            if not req.replace:
                return "exists", "rejected"
            if any(i.get("name") == backup for i in items):
                # A second replacement must not silently destroy an existing credential.
                return "a backup from this same second exists; try again in a moment", "pending"
            bw.rename_item(existing["id"], backup)
            renamed = existing["id"]
            if req.project is None and existing.get("collectionIds"):
                col = existing["collectionIds"][0]  # a replace stays where the item was
        new_id = None
        try:
            new_id = bw.create_item(req.name, org_id, col, value, req.field,
                                    notes or (req.purpose if req.field == "password" else None), expires)
            stored = value_of(bw.get_item(new_id), req.field) or ""
            ok = hmac.compare_digest(digest(stored), digest(value))
            stored = None
            if not ok:
                bw.delete_item(new_id)
                new_id = None
                if renamed:
                    bw.rename_item(renamed, req.name)
                return "verify-failed", "pending"
        except Exception:  # not only BwError: never leave the item under its backup name
            self._undo(bw, new_id, renamed, req.name)
            raise
        if renamed:
            return f"replaced {req.name}; old value kept as {backup}", "replaced"
        return f"stored {req.name} in {req.org}-org", "stored"

    @staticmethod
    def _undo(bw, new_id, renamed, name):
        """Best effort after a failed write: drop the new item, give the old one its name back."""
        for step in ((lambda: bw.delete_item(new_id)) if new_id else None,
                     (lambda: bw.rename_item(renamed, name)) if renamed else None):
            try:
                if step:
                    step()
            except Exception:
                pass


def public(r, owner=False, who=None):
    """A request as JSON. Agent-facing views (any tailnet machine) never name another item: a
    near-duplicate is only `true` there; owner listings show its name. `who` also gets the access
    check for the routes that name it: route facts, the result and tool counts, never text the
    upstream server wrote."""
    flags = dict(r.flags)
    flags.pop("ssh_profile", None)
    if not owner and flags.get("near_duplicate"):
        flags["near_duplicate"] = True
    out = {"id": r.id, "name": r.name, "org": r.org, "project": r.project, "field": r.field,
           "purpose": r.purpose, "replace": r.replace, "status": r.status, "created": r.created,
           "flags": flags, "result": r.result, "encode": r.encode, "oauth": r.oauth}
    if owner:  # who asked: the purpose text is the requester's own words
        out["requester"] = r.requester
    if who and r.access.get("routes"):
        out["access"] = [{"route": a["name"], "paths": a["paths"], "check": a.get("check", ""),
                          "detail": a.get("detail", ""),
                          "tools": {g: sum(t.get("group") == g for t in a.get("tools", []))
                                    for g in ("read", "change", "delete")}}
                         for a in r.access["routes"] if who in a["nodes"]]
    return out


class Handler(BrokerHandler):
    console_cookie = None

    def end_headers(self):
        if self.console_cookie is not None:
            self.send_header("Set-Cookie", self.console_cookie)
        self.send_header("Content-Security-Policy", self.server.ctx["csp"] + "; img-src data:")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def handle_guarded(self):
        zone = console.display_zone.set("UTC")
        self.console_cookie = None
        self.session_timer = ""
        try:
            self.guarded(self.handle_any, "?", "-")
        finally:
            console.display_zone.reset(zone)

    def send_bytes(self, status, data, content_type):
        if content_type.startswith("text/html") and self.session_timer:
            timer = self.session_timer.encode()
            data = data.replace(b"</body>", timer + b"</body>", 1) if b"</body>" in data else data + timer
        super().send_bytes(status, data, content_type)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_guarded

    def deny(self, who, route, status, msg, note=""):
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/v1/"):  # the command-line clients read plain text
            self.send_text(status, msg)
        else:  # a person's browser: the page everything else uses, with the code
            ctx = self.server.ctx
            again = self.command == "POST" and re.fullmatch(r"/(pair|approve)/[a-f0-9]{40}", path)
            link = (f'<p><a class="back" href="{html.escape(ctx["prefix"] + path)}">Try again</a></p>' if again else
                    "" if path == "/" else
                    f'<p><a class="back" href="{html.escape(ctx["prefix"])}/">Back to requests</a></p>')
            if path in ("/login","/connections","/sessions","/logout"):
                link = f'<p><a class="back" href="{html.escape(ctx["prefix"])}/login">Return to sign-in</a></p>'
            if path == "/settings":
                link = f'<p><a class="back" href="{html.escape(ctx["prefix"])}/settings">Return to settings</a></p>'
            page = ctx["template"].replace("Credential entry", "Something went wrong").replace(
                "{{result}}", "").replace("{{pending}}", result_note(f"Error {status}: {msg}") + link)
            self.send_bytes(status, page.encode(), "text/html; charset=utf-8")
        self.audit(who, route, status, note)

    def handle_any(self):
        ctx = self.server.ctx
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        if approval_rpc.sensitive(path):
            key = ctx["approval_front"]
            provided = self.headers.get(approval_rpc.HEADER, "").encode()
            if not (key and self.client_address[0] == "127.0.0.1" and hmac.compare_digest(
                    provided, approval_rpc.proof(key, self.command, path, peer_ip(self)).encode())):
                return self.deny("?", "approval", 403, "authenticated broker front required")
        if path == "/v1/workload-check":
            if self.command != "POST":
                return self.send_empty(403)
            body = self.read_body(1024)
            if not body:
                return self.send_empty(403)
            result = self.approval_call("-", op="workload-check", body=json.loads(body))
            if result is not None:
                if result:
                    return self.send_text(200, result)
                self.send_empty(403)
            return
        if path in ("/v1/suspect", "/v1/unsuspect"):
            return self.mark(path[len("/v1/"):])
        if path == "/v1/oauth-refresh":
            return self.mark("oauth-refresh")
        if path == "/v1/github-authorize":
            secret = ctx["loopback_secret"]
            if (self.command != "POST" or self.client_address[0] != "127.0.0.1" or not secret
                    or not hmac.compare_digest(self.headers.get("X-Broker-Loopback", "").encode(), secret.encode())):
                return self.send_empty(403)
            data = self.json_body("loopback", "github")
            if data is None:
                return
            status, result = ctx["approval_rpc"](dict(op="github-authorize", peer=data.pop("peer"), body=data))
            if status != 200:
                return self.send_empty(status)
            return self.send_json(200, result)
        if path == "/v1/mcp-tools":
            return self.tools_seen()
        if self.headers.get("X-Broker-Workloads"):
            who, tagged, _ = ctx["whois"].device(peer_ip(self))
            owner = not tagged and who in ctx["owners"] and who not in ctx["agent_nodes"]
        else:
            who = ctx["whois"].machine(peer_ip(self))
            owner = (who not in ctx["agent_nodes"]
                     and ctx["whois"].owner_machine(peer_ip(self)) in ctx["owners"])
        if not who:
            return self.deny(who, "entry", 403, "unknown caller")
        forms = {"/generate": self.allow_generation, "/submit": self.submit_form, "/replace": self.replace_form, "/ignore": self.ignore_form,
                 "/remove": self.remove_request_form, "/remove-key": self.remove_key_form,
                 "/oauth-app": self.oauth_app_form,
                 "/ignore-similar": self.ignore_similar_form, "/ignore-expired": self.ignore_expired_form}
        match = re.fullmatch(r"/(pair|approve)/([a-f0-9]{40})", path)
        access = re.fullmatch(r"/access/(r_[a-z2-7]{10})", path)
        start = re.fullmatch(r"/oauth/start/(r_[a-z2-7]{10})", path)
        # Pairing bootstraps sign-in. OAuth returns verify the initiating session by state.
        if (path in ("/", "/home", "/settings", "/login", "/logout", "/sessions", "/connections", "/jobs", "/workloads")
                or path in forms or access or start or (match and match[1] == "approve")):
            if not owner:
                return self.deny(who, "console", 403, "Approver device required")
            if console.gate(self, who, path, parts.query):
                return
        if path == "/settings":
            return settings_page.serve(self, who, parts.query)
        if path == "/home":
            return self.only("GET", who, "home") or home.serve(self, who)
        if path == "/workloads":
            return workload_page.serve(self, who)
        if path == "/jobs":
            if self.command != "POST":
                return self.deny(who,"jobs",405,"POST required")
            return inbox.decide(self,who)
        if path == "/v1/jobs":
            worker = who in ctx["ssh_workers"]
            if self.command != "POST" or (who not in ctx["agent_nodes"] and not worker):
                return self.deny(who,"jobs",403,"Machine request required")
            body = self.body(who,"jobs","application/json",35000)
            if body is not None:
                if not isinstance(body, dict) or worker != (body.get("action") in ("ssh-claim", "ssh-finish", "ssh-generate")):
                    return self.deny(who,"jobs",403,"Wrong machine role")
                if body.get("action") == "ssh-generate":
                    return self.generated_key(who, body)
                if body.get("action") == "request" and body.get("kind") == "ssh":
                    return self.ssh_request(who, body)
                answer = self.approval_call(who,op="agent-jobs",body=body)
                if answer is not None:
                    self.send_json(200,answer)
                    self.audit(who,"jobs",200)
            return
        if path == "/v1/native-session":
            if who not in ctx["agent_nodes"] or self.command != "POST":
                return self.deny(who,"sessions",403,"Agent report required")
            report = self.body(who,"sessions","application/json",256)
            if report is not None:
                answer = self.approval_call(who,op="native-report",report=report)
                if answer is not None:
                    self.send_json(200,answer)
                    self.audit(who,"sessions",200)
            return
        if path == "/sessions":
            if not owner:
                return self.deny(who,"sessions",403,"Approver device required")
            if __package__:
                from .brokerlib.native_sessions import serve
            else:
                from brokerlib.native_sessions import serve
            return serve(self,who)
        if path == "/connections":
            if not owner:
                return self.deny(who,"connections",403,"Approver device required")
            return connections.serve(self, who)
        if path == "/v1/route-requests":
            if self.command != "POST":
                return self.deny(who, "proposal", 405, "POST required")
            spec = self.json_body(who, "proposal")
            if spec is not None:
                rid = self.approval_call(who, op="propose", spec=spec)
                if rid is not None:
                    self.send_json(201, {"id": rid})
                    self.audit(who, "proposal", 201)
            return
        if path == "/v1/updates":  # an agent machine asks which updates wait, to hand the owner their links
            if self.command != "GET":
                return self.deny(who, "updates", 405, "GET required")
            found = self.approval_call(who, op="updates")
            if found is not None:
                self.send_json(200, {"updates": found})
                self.audit(who, "updates", 200)
            return
        if path == "/v1/bellhop-grants":  # a bellhop fetches the commands the owner approved for it
            if self.command != "GET":
                return self.deny(who, "bellhop", 405, "GET required")
            grants = self.approval_call(who, op="bellhop-grants")
            if grants is not None:
                self.send_json(200, grants)
                self.audit(who, "bellhop", 200)
            return
        if match:
            if not owner:
                return self.deny(who, "approval", 403, "approver device required")
            return self.approval_page(who, *match.groups())
        if access:
            return self.only("GET", who, "entry") or self.access_page(who, access.group(1))
        if start or path == "/oauth/callback":
            if not owner:
                return self.deny(who, "oauth", 403, "not allowed")
            return self.only("GET", who, "oauth") or (
                self.oauth_start(who, start.group(1), parts.query) if start else self.oauth_callback(who, parts.query))
        m = REQ_PATH.match(path)
        if path in ("/v1/requests", "/v1/requests/if-missing", "/v1/requests/material") and self.command == "POST":
            return self.create(who, conditional=path != "/v1/requests")
        if m and not m.group(2):
            return self.only("GET", who, f"request/{m.group(1)}") or self.show(who, m.group(1))
        known = path in ("/v1/requests", "/v1/replace", "/") or path in forms or m
        if not known:
            return self.deny(who, "entry", 404, "not found")
        route = f"request/{m.group(1)}" if m else "entry"
        if not owner:
            return self.deny(who, route, 403, "not allowed")
        if m:
            return self.only("POST", who, route) or self.submit_json(who, m.group(1))
        if path == "/v1/requests":
            return self.only("GET", who, route) or self.listing(who, parts.query)
        if path == "/v1/replace":
            return self.only("POST", who, route) or self.replace_json(who)
        if path == "/":
            return self.only("GET", who, route) or self.page(who, parts.query)
        return self.only("POST", who, route) or forms[path](who)

    def approval_call(self, who, inline=False, **msg):
        """The worker's answer, or None once an error page is sent. With inline, a wrong or reused
        code comes back as a CodeError instead, for the form to show under its button."""
        if msg["op"] == "native-sessions":
            msg["session"] = self.console_session
        try:
            status, data = self.server.ctx["approval_rpc"](dict(peer=peer_ip(self), **msg))
        except (ValueError, OSError):
            return self.deny(who, "approval", 503, "approval worker unavailable; pair an approver device on the broker")
        if inline and status in (403, 429) and data in approval_rpc.CODE_ERRORS:
            return console.CodeError(approval_rpc.CODE_ERRORS[data], status)
        if status != 200:
            return self.deny(who, "approval", status, data)
        return data

    def owner_template(self, who, signed_in):
        ctx = self.server.ctx
        if not signed_in:
            return ctx["template"]
        prefix = html.escape(ctx["prefix"])
        return ctx["template"].replace(console.header(prefix, ""),
            console.header(prefix, "", console.logout_csrf(ctx, who)), 1)

    def approval_page(self, who, kind, rid):
        ctx = self.server.ctx
        current = self.console_session if kind == "approve" else ""
        token = hmac.digest(ctx["page_token"].encode(), f"{who}/{kind}/{rid}/{current}".encode(), "sha256").hex()
        pairing, command, main, error = kind == "pair", False, "<main>", None
        title = "Pair your authenticator" if pairing else "Approve API access"
        if self.command not in ("GET", "POST"):
            return self.deny(who, "approval", 405, "GET or POST required")
        if self.command == "POST":
            form = self.body(who, "approval", "application/x-www-form-urlencoded", 1024)
            if form is None:
                return
            if not hmac.compare_digest(form.get("token", "").encode(), token.encode()):
                return self.deny(who, "approval", 403, "reload the review page")
            lasts = form.get("lasts", "0")
            if pairing:
                result = self.approval_call(who, op="pair-confirm", id=rid, inline=True, code=form.get("code", ""))
            elif form.get("reject"):
                result = self.approval_call(who, op="reject", id=rid, session=current)
            else:
                duration = int(lasts) if lasts.isdecimal() and len(lasts) < 9 else -1
                result = self.approval_call(who, op="approve", id=rid, session=current, lasts=duration)
            if result is None:
                return
            if isinstance(result, console.CodeError):  # the same page again, the message under the button
                error = str(result)
        if self.command == "POST" and not error:
            # The whole page is the answer: a drawn mark, the result as the heading, one sentence, one button.
            title, line, hint = (html.escape(str(result)).split("\n") + ["", ""])[:3]
            no = form.get("reject") and not pairing
            names = re.sub(r"`([^`]+)`", r'<b class="id">\1</b>', line)
            main = '<main class="seal">'
            card = confirmation_content(ctx, names, hint, rejected=no)
        else:
            data = (self.approval_call(who, op="pair-view", id=rid) if pairing else
                    self.approval_call(who, op="review", id=rid, session=current))
            if data is None:
                return
            show_form = True
            expires = data.get("expires") if isinstance(data, dict) else None
            if pairing:
                data = data["uri"] if isinstance(data, dict) else data  # a worker from before the countdown
                try:
                    png = ctx["qr_png"](data)
                except (OSError, subprocess.SubprocessError):
                    return self.deny(who, "pair", 503, "broker QR encoder unavailable")
                image = base64.b64encode(png).decode()
                card = ('<p>Scan this QR code with your authenticator. Then enter its six-digit code '
                        'to confirm pairing.</p><img alt="Authenticator pairing QR code" '
                        f'src="data:image/png;base64,{image}">')
            elif "mcp" in data["spec"]:
                spec, state, e, diff = data["spec"], data["state"], html.escape, data["diff"]
                show_form, command, title = state == "pending", "tools", "Approve an MCP server's tools"
                risky = sum(v != "read" for v in {**diff["added"], **diff["changed"]}.values())
                sentence = (f'The server behind route {spec["mcp"]} lists {diff["total"]} tools.' if diff["first"] else
                            f'The server behind route {spec["mcp"]} added {len(diff["added"])} tools, {risky} of '
                            f'which can change data, and removed {len(diff["removed"])}.')
                names = dict(GROUPS)

                def chips(tools):
                    return "".join(f'<span class="chip">{e(k)}</span><span class="hint">{e(names[v])}</span><br>'
                                   for k, v in tools.items()) or '<span class="hint">None</span>'
                card = f'<p class="lead">{e(sentence)}</p>'
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Approved")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                rows = [("Route", f'<code>{e(spec["mcp"])}</code>'), ("Server", f'<code>{e(spec["upstream"])}</code>'),
                        ("Tools now" if diff["first"] else "Added", chips(diff["added"])),
                        *([] if diff["first"] else [
                            ("Label changed", chips(diff["changed"])),
                            ("Removed", "".join(f'<span class="chip">{e(k)}</span>' for k in diff["removed"])
                             or '<span class="hint">None</span>')]),
                        ("After it", '<span class="hint">Calls to a tool this server adds later are refused until '
                         "you approve it here. The labels are the server's own.</span>"),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
            elif "code" in data["spec"]:
                spec, state, e = data["spec"], data["state"], html.escape
                show_form, command, title = state == "pending", "code", "Approve a ValetKey update"
                role, old, new = spec["code"], spec["from"], spec["to"]
                machine = "The broker" if role == "broker" else f'The {role} {data["node"]}'
                sentence = (f'{machine} asks to update its ValetKey code from {old[:7] or "a version it does not know"} '
                            f'to {new[:7]}.')
                # built here from a checked owner/name and two commits, never sent in
                review = (f'https://github.com/{spec["repo"]}/compare/{old}...{new}' if old else
                          f'https://github.com/{spec["repo"]}/tree/{new}')
                card = (f'<div class="flow" role="img" aria-label="{e(sentence)}">'
                        f'<div><span class="hint">ValetKey on:</span><b class="id">'
                        f'{e(role if role == "broker" else data["node"])}</b></div><span class="to"></span>'
                        f'<div><span class="hint">Installed now:</span><b class="id">{e(old[:7] or "not known")}</b></div>'
                        '<span class="to"></span>'
                        f'<div class="adds"><span class="hint">Would become:</span><b class="id">{e(new[:7])}</b>'
                        '</div></div>')
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Approved")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                rows = [("Repository", f'<code>{e(spec["repo"])}</code><br><a href="{e(review)}" rel="noreferrer">'
                         "Read the changes on GitHub</a>"),
                        ("Commit", f'<code>{e(new)}</code><br><span class="hint">The {e(role)} fetches exactly this '
                         "commit from its own repository, and only if it continues the code it runs.</span>"),
                        ("Changes", (f'{spec["count"]} commits' if spec["count"] != 1 else "1 commit")
                         + "".join(f'<br><span class="chip">{e(t)}</span>' for t in spec["titles"])
                         + '<br><span class="hint">The newest titles, as written by whoever pushed them.</span>'),
                        ("After it", f'<span class="hint">The new code runs as root on the {e(role)}, so read the '
                         "changes first. The machine keeps a copy of the code it runs and puts it back if the new "
                         "code does not come up.</span>"),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
            elif data["spec"].get("bellhop") == "install":
                spec, state, e = data["spec"], data["state"], html.escape
                show_form, command, title = state == "pending", "install", "Approve installing a tool"
                package = spec["source"].partition(":")[2]
                page = f"https://www.npmjs.com/package/{package}"  # built here, never sent in
                sentence = f'{spec["asker"]} asks to install {package} on the bellhop {data["node"]}.'
                card = (f'<div class="flow" role="img" aria-label="{e(sentence)}">'
                        f'<div><span class="hint">Agent machine:</span><b class="id">{e(spec["asker"])}</b></div>'
                        '<span class="to"></span>'
                        f'<div class="adds"><span class="hint">Installs on:</span><b class="id">{e(data["node"])}</b>'
                        '</div><span class="to"></span>'
                        f'<div><span class="hint">Package:</span><b class="id">{e(package)}</b></div></div>')
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Approved")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                fits = {"local": "Needs no key. It can be installed on the agent machine instead.",
                        "broker": "Usually better through a broker route than installed.",
                        "bellhop": "Works on the bellhop, for commands that need no project folder.",
                        "project": "Its main command needs the whole project folder with its login: that works "
                                   "only with a command you approve with the project folder.",
                        "no": "Not compatible: it would run code or a connection next to its key."}.get(spec.get("fits"))
                rows = [("Package", f'<code>{e(spec["source"])}</code><br><a href="{e(page)}" rel="noreferrer">'
                         "Who publishes it</a>"),
                        ("Requested by", f'<span class="chip">{e(spec["asker"])}</span>'),
                        ("Reason given", e(spec["why"])),
                        ("Fits ValetKey", e(fits) if fits else '<span class="hint">Not on ValetKey\'s list of '
                         "known tools. Check its publisher and what it runs before you approve.</span>"),
                        ("After it", '<span class="hint">The bellhop installs the newest release with npm, as '
                         "root, within the hour. Nothing can call it until you sign it in and add it to "
                         "bellhop.toml at the bellhop's console.</span>"),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
            elif data["spec"].get("bellhop") == "update":
                spec, state, e = data["spec"], data["state"], html.escape
                vault = spec["source"] == approval_rpc.VAULT_SOURCE  # the vault's own Vaultwarden, not a tool on the bellhop
                show_form, command = state == "pending", "vault" if vault else "update"
                title = "Approve a vault update" if vault else "Approve a tool update"
                sentence = (f'The {"vault" if vault else "bellhop"} {data["node"]} asks to update {spec["tool"]} '
                            f'from {spec["from"]} to {spec["to"]}.')
                package = spec["source"].partition(":")[2]
                # built here, never sent in
                release = (f'https://github.com/dani-garcia/vaultwarden/releases/tag/{spec["to"]}' if vault else
                           f'https://www.npmjs.com/package/{package}/v/{spec["to"]}')
                card = (f'<div class="flow" role="img" aria-label="{e(sentence)}">'
                        f'<div><span class="hint">Tool on {e(data["node"])}:</span><b class="id">{e(spec["tool"])}</b>'
                        '</div><span class="to"></span>'
                        f'<div><span class="hint">Installed now:</span><b class="id">{e(spec["from"])}</b></div>'
                        '<span class="to"></span>'
                        f'<div class="adds"><span class="hint">Would become:</span><b class="id">{e(spec["to"])}</b>'
                        '</div></div>')
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Approved")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                rows = [("Tool", f'<code>{e(spec["tool"])}</code>'),
                        ("Source", f'<code>{e(spec["source"])}</code><br><span class="hint">'
                         + ("Vaultwarden's own image on Docker Hub. The vault fetches exactly this release from "
                            "there, and nothing else." if vault else
                            "set in bellhop.toml at the bellhop's console. The bellhop installs exactly this "
                            "release from there, and nothing else.") + "</span>"),
                        ("Released", f'{e(spec["released"])}<br><a href="{e(release)}" rel="noreferrer">'
                         "Read about this release</a>"),
                        ("After it", '<span class="hint">'
                         + ("Vaultwarden stops for about a minute. The vault keeps a copy of its data first, and "
                            "puts the copy and the earlier version back if the new one does not answer."
                            if vault else
                            "Look at the tool's allow list: a release can add commands under words you already "
                            "allow. The earlier version can be put back at the bellhop's console.") + "</span>"),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
            elif "bellhop" in data["spec"]:
                spec, state, e = data["spec"], data["state"], html.escape
                project = spec.get("project") is True
                show_form, command = state == "pending", True
                title = "Approve a bellhop command with the project folder" if project else "Approve a bellhop command"
                line = " ".join([spec["tool"], *spec["words"]])
                sentence = (f'{spec["asker"]} asks to run {line} on the bellhop {data["node"]}'
                            + (", inside its project folder." if project else "."))
                card = (f'<div class="flow" role="img" aria-label="{e(sentence)}">'
                        f'<div><span class="hint">Agent machine:</span><b class="id">{e(spec["asker"])}</b></div>'
                        '<span class="to"></span>'
                        f'<div class="adds"><span class="hint">Asks the bellhop:</span><b class="id">{e(data["node"])}</b>'
                        '</div><span class="to"></span>'
                        f'<div><span class="hint">To run:</span><b class="id">{e(line)}</b></div></div>')
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Allowed")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                rows = [("Tool", f'<code>{e(spec["tool"])}</code>'),
                        ("Command", f'<code>{e(line)}</code><br><span class="hint">and whatever follows these words. '
                         "The bellhop still refuses its blocked options, paths outside the job folder and "
                         "anything that touches the login.</span>"),
                        ("For", f'<span class="chip">{e(spec["asker"])}</span>'
                         '<span class="hint">no other machine</span>'),
                        ("Reason given", e(spec["why"])),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                if project:
                    rows.insert(2, ("Project folder", "Goes along. The files git tracks in the project on "
                                    f'{e(spec["asker"])} are copied to the bellhop, and the command runs inside '
                                    'them. <span class="hint">Files ignored by git, such as .env and '
                                    "node_modules, stay on the agent machine.</span>"))
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
                if project:  # the exception the owner accepts, said once, where the decision is made
                    card += ('<p class="flag">The agent writes that folder. If it puts code or settings there '
                             "that this tool runs or obeys, they run next to the tool's login on the bellhop "
                             "and could copy it. Approve only a command that uploads the folder and builds "
                             "elsewhere, such as <code>vercel deploy</code>, and sign the bellhop's copy of the "
                             "tool in with a login limited to this project.</p>")
            else:
                spec, state, e = data["spec"], data["state"], html.escape
                show_form = state == "pending"
                key = e(spec["org"] + "/" + spec["item"])
                # Who calls, the key the broker adds and where the call goes, as a small diagram.
                # A screen reader gets it as one sentence.
                raw_key, joins = spec["org"] + "/" + spec["item"], "join" in spec
                sentence = (f'{data["node"]} asks to join route {spec["join"]}, which sends the key {raw_key} '
                            f'to {spec["upstream"]}.' if joins else
                            f'{data["node"]} asks to use the key {raw_key} on {spec["upstream"]}.')
                card = (f'<div class="flow" role="img" aria-label="{e(sentence)}">'
                        f'<div><span class="hint">{"Machine joining the route" if joins else "Agent machine"}:</span>'
                        f'<b class="id">{e(data["node"])}</b></div><span class="to"></span>'
                        f'<div class="adds"><span class="hint">Broker adds the key:</span><b class="id">{key}</b></div>'
                        '<span class="to"></span>'
                        f'<div><span class="hint">Sends the call to:</span><b class="id">{e(spec["upstream"])}</b>'
                        '</div></div>')
                pill = {"pending": ("pending", "Waiting for approval"), "active": ("active", "Active"),
                        "failed": ("bad", "Not installed"), "recovery": ("bad", "Not installed")}.get(
                    state, ("bad" if state == "rejected" else "", state.capitalize()))
                rows = [("Route", f'<code>{e(spec.get("join") or spec["name"])}</code>'),
                        ("Methods", "".join(f'<span class="chip">{e(m)}</span>' for m in spec["methods"])),
                        ("Paths", "".join(f"<code>{e(p)}</code><br>" for p in spec["paths"])
                         + '<span class="hint">and everything under them</span>'),
                        *([("Tools", '<span class="hint">only the tools its server labels read-only</span>'
                            if spec["tools"] == "read-only"
                            else "".join(f'<span class="chip">{e(t)}</span>' for t in spec["tools"])
                            + '<span class="hint">no other tool can be called</span>')]
                          if spec.get("tools") else []),
                        *([("Already used by", "".join(f'<span class="chip">{e(n)}</span>' for n in spec["nodes"])
                            + '<br><span class="hint">Nothing else about the route changes</span>')]
                          if "join" in spec else []),
                        ("Key sent as", "Bearer token from your sign-in, renewed by the broker"
                         if spec.get("auth") == "oauth" else
                         e(auth_label(spec.get("auth_header", "Authorization"),
                                      AUTH_FORMATS.get(spec.get("auth"), spec.get("auth"))
                                      or ("{}" if "auth_header" in spec else "Bearer {}"),
                                      spec.get("query", ""), spec.get("prefix", "")))),
                        *([("Also sent", "".join(f"<code>{e(i)}</code> in the {e(h)} header<br>"
                                                 for h, i in sorted(spec["also"].items())))]
                          if spec.get("also") else []),
                        *([("Checked against", f'<code>{e(spec["ca"])}</code><br><span class="hint">a certificate '
                            'file on the broker, in place of the public authorities</span>')]
                          if spec.get("ca") else []),
                        ("Status", f'<span class="pill {pill[0]}">{e(pill[1])}</span>')]
                card += ('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                         + "</dl>")
                if state in ("failed", "recovery"):  # approved, but the broker could not install it
                    check = f'<code>sudo valetkey-broker check {e(spec["org"])}</code>'
                    card += ('<p class="flag">The broker could not install this route. Usually a key fails its '
                             f"check: at the broker's console, {check} says which. "
                             + ("It has not yet put the previous routes back, so other routes wait too; the next "
                                "route you approve does that first. " if state == "recovery" else
                                "Nothing else changed. ")
                             + "Once the check passes, ask the agent to request this route again.</p>")
            if show_form:
                button = ("Confirm pairing" if pairing else "Approve this update" if command in ("update", "vault", "code") else
                          "Approve this install" if command == "install" else
                          "Approve this tool list" if command == "tools" else
                          "Approve this command" if command else "Approve this route")
                described = ' aria-describedby="code-error"' if error else ""
                # One wrapper for the request and the form: on a wide screen they sit side by side.
                card = ('<div class="approve">' + card
                        + f'<form method="post" action="{html.escape(ctx["prefix"])}/{kind}/{rid}">'
                         f'<input type="hidden" name="token" value="{token}">'
                         + (f'<p class="deadline">{timer(expires - ctx["clock"](), "This link expires in ", "This link has expired")}</p>'
                            if expires else "") +
                         ("" if pairing or command in ("update", "vault", "code", "tools", "install") else
                          '<label for="lasts">Access lasts</label><select id="lasts" name="lasts">'
                          + "".join(f'<option value="{n}">{html.escape(text[0].upper() + text[1:])}</option>'
                                    for n, text in approval_rpc.LASTS.items()) + "</select>") +
                         ("" if not pairing else '<label id="code-label" for="code">Authenticator code</label>'
                         '<input id="code" class="code" type="password" '
                         'inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" '
                         f'name="code" required{described}>') +
                         f'<button class="wide" type="submit" aria-live="polite">'
                         f'<span class="spin" aria-hidden="true"></span>{button}</button>'
                         + (f'<p class="code-error" id="code-error" role="alert">{html.escape(error)}</p>'
                            if error else "")
                         + ("" if pairing else '<button class="wide quiet" type="submit" name="reject" value="1" '
                            'formnovalidate>Reject</button>') + '</form></div>')
        page = self.owner_template(who, current).replace("Credential entry", title).replace("<main>", main).replace(
            "{{result}}", "").replace("{{pending}}", card)
        self.send_bytes(200, page.encode(), "text/html; charset=utf-8")
        self.audit(who, kind, 403 if error else 200)

    def only(self, method, who, route):
        if self.command != method and not (method == "GET" and self.command == "HEAD"):
            self.deny(who, route, 405, "method not allowed")
            return True
        return False

    # --- bodies ---

    def body(self, who, route, ctype, limit):
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != ctype:
            return self.deny(who, route, 415, f"content type must be {ctype}")
        raw = self.read_body(limit)
        if raw is None:
            self.close_connection = True
            return self.deny(who, route, 413, "body too large")
        try:
            text = raw.decode("utf-8")
            if ctype == "application/json":
                obj = json.loads(text)
            else:
                obj = {k: v[0] for k, v in urllib.parse.parse_qs(
                    text, keep_blank_values=True, max_num_fields=20).items()}
        except ValueError:
            return self.deny(who, route, 400, "bad body")
        if not isinstance(obj, dict):
            return self.deny(who, route, 400, "body must be a JSON object")
        return obj

    def json_body(self, who, route):
        return self.body(who, route, "application/json", MAX_JSON)

    def form_body(self, who, route):
        limit = 2 * MAX_FORM if route == "entry" else MAX_FORM
        form = self.body(who, route, "application/x-www-form-urlencoded", limit)
        if form is not None and not hmac.compare_digest(
                form.get("token", "").encode(), self.server.ctx["page_token"].encode()):
            return self.deny(who, route, 403, "reload the page and try again", "bad-token")
        return form

    # --- loopback marks ---

    def tools_seen(self):
        """The read service's daily look at an MCP server's tools, handed on to the approval worker."""
        ctx = self.server.ctx
        given = self.headers.get("X-Broker-Loopback", "")
        if not hmac.compare_digest(given.encode(), ctx["loopback_secret"].encode()):
            return self.deny("loopback", "mcp-tools", 403, "not allowed")
        if self.only("POST", "loopback", "mcp-tools"):
            return
        b = self.json_body("loopback", "mcp-tools")
        if b is None:
            return
        try:
            status, rid = ctx["approval_rpc"](dict(op="tools-seen", org=b.get("org"), route=b.get("route"),
                                                   tools=b.get("tools")), timeout=10)
        except (ValueError, OSError):
            status, rid = 503, None  # no approval worker: nobody is paired, so nothing can be approved yet
        self.send_empty(204 if status == 200 else status)
        self.audit("loopback", "mcp-tools", 204 if status == 200 else status,
                   f"{b.get('org')}/{b.get('route')}" + (" proposed" if status == 200 and rid else ""))

    def mark(self, kind):
        ctx = self.server.ctx
        given = self.headers.get("X-Broker-Loopback", "")
        if not hmac.compare_digest(given.encode(), ctx["loopback_secret"].encode()):
            return self.deny("loopback", kind, 403, "not allowed")
        if self.only("POST", "loopback", kind):
            return
        b = self.json_body("loopback", kind)
        if b is None:
            return
        name, org = b.get("name"), b.get("org")
        if org not in routes_mod.ORGS or not isinstance(name, str) or not routes_mod.NAME_RE.match(name):
            return self.deny("loopback", kind, 400, "bad mark")
        if kind == "oauth-refresh":
            result = ctx["entry"].oauth_refresh(name, org)
            self.send_json(200, {"result": result})
            return self.audit("loopback", kind, 200, f"{org}/{name} {result}")
        ctx["store"].mark_suspect(name, org, kind == "suspect")
        self.send_empty(204)
        self.audit("loopback", kind, 204, f"{org}/{name}")

    # --- sign-in to a service (OAuth), owner side ---

    def oauth_start(self, who, rid, query):
        """Send the owner's browser to the service's own sign-in page."""
        ctx, route = self.server.ctx, f"request/{rid}"
        sig = urllib.parse.parse_qs(query).get("sig", [""])[0]
        if not hmac.compare_digest(sig.encode(), oauth_sig(ctx, rid).encode()):
            return self.deny(who, route, 403, "reload the page and try again", "bad-token")
        r = ctx["store"].get(rid)
        if not r or r.status != "pending" or not r.oauth:
            return self.deny(who, route, 409, "this request is not waiting for a sign-in")
        app = noted_app(ctx, rid) or (ctx["entry"].oauth_app(r.name, r.org, r.oauth) if r.replace else None)
        try:
            address, ticket, pending = ctx["entry"].oauth.start(r.oauth, ctx["public_url"] + "/oauth/callback", app)
        except oauth.Failed as exc:
            return self.redirect(who, route, str(exc), "sign-in not started", rid, 502)
        now, waiting = ctx["clock"](), ctx["oauth_pending"]
        for old in [t for t, p in waiting.items() if p["until"] <= now] + list(waiting)[:-20]:
            waiting.pop(old, None)
        waiting[ticket] = dict(pending, rid=rid, who=who, until=now + oauth.PENDING_FOR,
                               console_session=self.console_session)
        self.see_other(who, route, address, "sign-in started")

    def oauth_app_form(self, who):
        """The owner's own app at a service that registers none by itself. Kept in memory for
        the sign-in that follows: the page's forms may not lead to another site, so the owner
        presses Sign in next."""
        form = self.form_body(who, "entry")
        if form is None:
            return
        ctx, rid = self.server.ctx, form.get("id", "")
        r = ctx["store"].get(rid) if REQ_PATH.match(f"/v1/requests/{rid}") else None
        if not r or r.status != "pending" or not r.oauth:
            return self.deny(who, "entry", 409, "this request is not waiting for a sign-in")
        route = f"request/{rid}"
        app = {k: " ".join(form.get(k, "").split()) for k in ("client_id", "client_secret", "scope")}
        form = None
        problem = oauth.app_problem(app)
        if problem:
            return self.redirect(who, route, problem, "app refused", rid, 400)
        noted_app(ctx, rid)  # forgets the old ones
        ctx["oauth_apps"][rid] = dict(app, until=ctx["clock"]() + oauth.PENDING_FOR)
        self.redirect(who, route, "App noted. Press Sign in within ten minutes.", "app noted", rid)

    def oauth_callback(self, who, query):
        """The service sent the owner back: swap the code for tokens and store them."""
        ctx = self.server.ctx
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        pending = ctx["oauth_pending"].pop(q.get("state", ""), None)
        if not pending or pending["until"] <= ctx["clock"]() or pending["who"] != who:
            return self.deny(who, "oauth", 400, "this sign-in was not started from this device, or took longer "
                             "than ten minutes; start it again from the entry page")
        # SameSite=Strict can omit the cookie on a cross-site return. Keep it server-side.
        check = self.approval_call(who, op="console-check", session=pending.pop("console_session", ""))
        if check is None:
            return
        if check.get("signed_in") is not True:
            return self.deny(who, "oauth", 403, "Session expired. Sign in and restart the service connection.")
        rid = pending["rid"]
        route = f"request/{rid}"
        if not q.get("code"):
            return self.redirect(who, route, "the service did not complete the sign-in", "sign-in refused", rid, 400)
        try:
            token, state = ctx["entry"].oauth.finish(pending, q["code"], ctx["clock"]())
        except oauth.Failed as exc:
            return self.redirect(who, route, str(exc), "sign-in failed", rid, 502)
        status, result = self.submit(rid, token, None, json.dumps(state))
        token = state = None
        if outcome(result) in ("stored", "replaced"):
            ctx["oauth_apps"].pop(rid, None)
            return self.see_other(who, route, f"{ctx['prefix']}/access/{rid}", outcome(result))
        self.redirect(who, route, result, outcome(result), rid, status)

    # --- agent side ---

    def allow_generation(self, who):
        form = self.form_body(who, "generate")
        if form is None:
            return
        entry = self.server.ctx["entry"]
        r = entry.store.get(form.get("id", ""))
        if not r or r.status != "pending" or not r.flags.get("ssh_profile"):
            return self.deny(who, "generate", 409, "A pending SSH profile request is required")
        now = time.monotonic()
        with entry.generation_lock:
            entry.generation = {k: v for k, v in entry.generation.items() if v > now}
            entry.generation[r.id] = now + 300
        self.redirect(who, "generate", "Generation allowed for five minutes. Run the command on the trusted server.",
                      "allowed", r.id)

    def generated_key(self, who, body):
        entry = self.server.ctx["entry"]
        rid = body.get("id")
        r = entry.store.get(rid) if isinstance(rid, str) else None
        profile = r.flags.get("ssh_profile") if r and r.status == "pending" else None
        if not profile or profile["worker"] != who or profile["alias"] != body.get("target"):
            return self.deny(who, "generate", 403, "Generation unavailable")
        # Only profile metadata goes to the approval process. No key in the RPC.
        proof = self.approval_call(who, op="ssh-generator", body=dict(
            action="ssh-generate", target=profile["alias"], binding=profile["binding"],
            route=body.get("route"), fingerprint=body.get("fingerprint")))
        if proof is None:
            return
        with entry.generation_lock:
            if proof != {"verified": True} or entry.generation.get(rid, 0) <= time.monotonic():
                return self.deny(who, "generate", 403, "Owner authorization required")
            if "value" not in body:
                status, current = entry.if_missing(r.name, r.org, None, r.field, r.purpose,
                                                   r.requester, "ssh-key", profile)
                if status != 200 or current is None or current.id != rid:
                    return self.deny(who, "generate", 409, "Check the pending item and inventory")
                return self.send_json(200, {"ready": True})
            del entry.generation[rid]
        status, result = self.submit(rid, body.get("value"), default_expiry(entry.clock()),
                                     fields={"public": body.get("public")})
        if status != 200:
            return self.deny(who, "generate", status, "Key was not stored")
        self.send_json(200, {"stored": True})
        self.audit(who, "generate", 200, "stored")

    def ssh_request(self, who, body):
        # Only the worker can resolve an allowed alias to its credential. Never send
        # the internal profile, route or item name back to the requesting agent.
        spec = self.approval_call(who, op="ssh-prepare", body=body)
        if spec is None:
            return
        key = spec["item"].endswith("/notes")
        method = "SSH private key" if key else "SSH password"
        status, request = self.server.ctx["entry"].if_missing(
            spec["item"].removesuffix("/notes"), spec["org"], None, "notes" if key else "password",
            f"{method} for trusted-server access to {body['target']}", who, "ssh-key" if key else "",
            dict(alias=body["target"], binding=spec["binding"], worker=spec["worker"]) if key else None)
        if status not in (200, 201):
            return self.deny(who, "jobs", status, request)
        if request is not None:
            self.send_json(200, dict(state="needs-entry", credential_id=request.id,
                                     method="key" if key else "password"))
            return self.audit(who, f"request/{request.id}", 200)
        answer = self.approval_call(who, op="agent-jobs", body=body, ssh_binding=spec["binding"])
        if answer is not None:
            self.send_json(200, answer)
            self.audit(who, "jobs", 200)

    def create(self, who, conditional=False):
        b = self.json_body(who, "request")
        if b is None:
            return
        purpose, replace, encode = b.get("purpose") or "", b.get("replace", False), b.get("encode", "")
        sign_in = b.get("oauth") or ""
        if not isinstance(sign_in, str):
            return self.deny(who, "request", 400, "oauth must be the address of the service")
        if not isinstance(purpose, str) or len(purpose) > MAX_PURPOSE:
            return self.deny(who, "request", 400, f"purpose must be text up to {MAX_PURPOSE} characters")
        if not isinstance(replace, bool):
            return self.deny(who, "request", 400, "replace must be true or false")
        entry = self.server.ctx["entry"]
        args = (b.get("name"), b.get("org"), b.get("project"), b.get("field", "password"), purpose)
        if conditional:
            if replace or encode or sign_in:
                return self.deny(who, "request", 400, "only new password or notes entries are supported")
            kind = b.get("kind", "")
            if not isinstance(kind, str):
                return self.deny(who, "request", 400, "invalid credential kind")
            status, r = entry.if_missing(*args, who, kind)
        else:
            status, r = entry.create(*args, replace, who, encode, sign_in)
        if status == 200 and r is None:
            self.send_json(200, {"status": "exists"})
            return self.audit(who, "request", 200)
        if status not in (200, 201):
            return self.deny(who, "request", status, r)
        self.send_json(status, public(r))
        self.audit(who, f"request/{r.id}", status, r.name)

    def show(self, who, rid):
        r = self.server.ctx["store"].get(rid)
        if not r:
            return self.deny(who, f"request/{rid}", 404, "unknown request")
        self.send_json(200, public(r, who=who))
        self.audit(who, f"request/{rid}", 200)

    # --- owner side ---

    def listing(self, who, query):
        status = urllib.parse.parse_qs(query).get("status", ["pending"])[0]
        if status != "pending":
            return self.deny(who, "entry", 400, "only status=pending is supported")
        store = self.server.ctx["store"]
        self.send_json(200, {"requests": [public(r, owner=True) for r in store.pending()],
                             "suspects": [{"name": n, "org": o, "since": s}
                                          for n, o, s in store.suspects_since()]})
        self.audit(who, "entry", 200)

    def submit(self, rid, value, expires=None, notes=None, *, fields=None):
        """(http status, result text) for a value submission."""
        r = self.server.ctx["store"].get(rid)
        if not r:
            return 404, "unknown request"
        if r.status != "pending":
            return 409, f"request is {r.status}"
        kind = r.flags.get("kind")
        info = {}
        if kind:
            fields = fields or {}
            try:
                if kind in material.CERTS:
                    value = ""  # store_certificate reads only the required component fields
                    expires = None
                else:
                    info = material.validate_single(kind, value, fields)
            except material.Invalid as exc:
                return 400, str(exc)
        if kind not in material.CERTS and (not isinstance(value, str) or not normalise(value)):
            return 400, "value must be a non-empty string"
        expires, err = check_expiry(expires, self.server.ctx["clock"]())
        if err:
            return 400, err
        ctx = self.server.ctx
        if bool(r.oauth) != bool(notes):
            return 409, "this request is filled by signing in to the service, not by a pasted value"
        result = ctx["entry"].store_value(r, value, expires, notes, fields=fields, info=info)
        if kind and outcome(result) == "stored":
            info.setdefault("expires", expires or "")
            ctx["store"].set_access(rid, info)
            return 200, result
        if outcome(result) in ("stored", "replaced"):
            # Which routes this key opens, and for an MCP server its tools; the value goes only
            # to those routes' own upstreams. Never fatal: the key is already stored.
            try:
                access = ctx["access_check"](routes_mod.load_routes(ctx["routes_path"]), r.org, r.name, value)
            except Exception:
                access = {"error": "Could not check what this key opens."}
            ctx["store"].set_access(rid, dict(access, expires=expires or ""))
        value = None
        return OUTCOME_STATUS.get(outcome(result), 409), result

    def submit_json(self, who, rid):
        b = self.body(who, f"request/{rid}", "application/json", 2 * MAX_JSON)
        if b is None:
            return
        status, result = self.submit(rid, b.get("value"), b.get("expires"), fields=b)
        b = None
        self.send_text(status, result)
        self.audit(who, f"request/{rid}", status, outcome(result))

    def replace_json(self, who):
        b = self.json_body(who, "entry")
        if b is None:
            return
        status, r = self.server.ctx["entry"].replace_request(b.get("name"), b.get("org"))
        if status >= 400:
            return self.deny(who, "entry", status, r)
        self.send_json(status, public(r, owner=True))
        self.audit(who, f"request/{r.id}", status, "replace")

    def see_other(self, who, route, location, note):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.audit(who, route, 303, note)

    def access_page(self, who, rid):
        r = self.server.ctx["store"].get(rid)
        if not r or r.status not in ("stored", "replaced"):
            return self.deny(who, f"request/{rid}", 404, "no stored key with this id")
        text = render_access_page(self.server.ctx, r, self.owner_template(who, self.console_session))
        self.send_bytes(200, text.encode(), "text/html; charset=utf-8")
        self.audit(who, f"request/{rid}", 200, "access")

    def redirect(self, who, route, result, note, rid=None, status=0):
        """Back to the page. `rid` puts the result under that request's card, where the
        owner just pressed the button, instead of at the top of the page. A refusal gives
        its `status`: the page then shows it as an error, with that code."""
        result, rid = (f"Error {status}: {result}" if status >= 400 else result)[:MAX_RESULT], rid or ""
        loc = (f"{self.server.ctx['prefix']}/?result={urllib.parse.quote_plus(result)}"
               f"&sig={result_sig(self.server.ctx, result, rid)}")
        if rid:
            loc += f"&for={urllib.parse.quote_plus(rid)}"
        self.send_response(303)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.audit(who, route, 303, note)

    def submit_form(self, who):
        form = self.form_body(who, "entry")
        if form is None:
            return
        rid = form.get("id", "")
        known = bool(REQ_PATH.match(f"/v1/requests/{rid}"))
        route = f"request/{rid}" if known else "entry"
        expires = "" if form.get("never") else form.get("expires", "")  # the box wins over a date
        status, result = self.submit(rid, form.get("value"), expires, fields=form)
        form = None
        if outcome(result) in ("stored", "replaced"):
            return self.see_other(who, route, f"{self.server.ctx['prefix']}/access/{rid}", outcome(result))
        self.redirect(who, route, result, outcome(result), rid if known else None, status)

    def replace_form(self, who):
        form = self.form_body(who, "entry")
        if form is None:
            return
        status, r = self.server.ctx["entry"].replace_request(form.get("name"), form.get("org"))
        if status >= 400:
            return self.redirect(who, "entry", r, "refused", status=status)
        self.redirect(who, f"request/{r.id}", f"replace request for {r.name} is open here", "replace", r.id)

    def ignore_form(self, who):
        """The owner has seen a "may be expired" mark and does not want it listed."""
        form = self.form_body(who, "entry")
        if form is None:
            return
        name, org = form.get("name"), form.get("org")
        if validate(name, org, None, "password"):
            return self.redirect(who, "entry", "nothing to ignore", "refused", status=400)
        self.server.ctx["store"].mark_suspect(name, org, False)
        self.redirect(who, "entry", f"{name} is no longer listed; it comes back if the service refuses it again",
                      f"ignored {org}/{name}")

    def remove_request_form(self, who):
        form = self.form_body(who, "entry")
        if form is None:
            return
        rid, store = form.get("id", ""), self.server.ctx["store"]
        r = store.get(rid) if REQ_PATH.match(f"/v1/requests/{rid}") else None
        if r is None or r.status != "pending":
            return self.redirect(who, "entry", "that request is no longer waiting", "refused", status=409)
        store.set_status(rid, "removed", "removed by the owner")
        self.redirect(who, f"request/{rid}", f"request for {r.name} removed; nothing was stored", "removed", rid)

    def ignore_similar_form(self, who):
        """The owner says a name is meant to be there: it is no longer compared with the others."""
        form = self.form_body(who, "entry")
        if form is None:
            return
        name, org = form.get("name"), form.get("org")
        if validate(name, org, None, "password"):
            return self.redirect(who, "entry", "nothing to ignore", "refused", status=400)
        self.server.ctx["store"].put_aside("similar", f"{org}/{name}")
        self.redirect(who, "entry", f"{name} is no longer compared with similar names", f"ignored-similar {org}/{name}")

    def ignore_expired_form(self, who):
        """The owner knows this key is past its date. It is listed again when the date changes."""
        form = self.form_body(who, "entry")
        if form is None:
            return
        name, org, date = form.get("name"), form.get("org"), form.get("date", "")
        if validate(name, org, None, "password") or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
            return self.redirect(who, "entry", "nothing to ignore", "refused", status=400)
        self.server.ctx["store"].put_aside("expired", f"{org}/{name}@{date}")
        self.redirect(who, "entry", f"{name} is no longer listed as expired", f"ignored-expired {org}/{name}")

    def remove_key_form(self, who):
        form = self.form_body(who, "entry")
        if form is None:
            return
        ctx = self.server.ctx
        result = ctx["entry"].remove_item(form.get("name"), form.get("org"), ctx["routes_path"])
        done = "moved to the vault" in result
        self.redirect(who, "entry", result, "removed-key" if done else "refused", status=0 if done else 409)

    def page(self, who, query):
        ctx = self.server.ctx
        current = self.console_session
        q = urllib.parse.parse_qs(query)
        result = q.get("result", [""])[0][:MAX_RESULT]
        rid = q.get("for", [""])[0]
        # Only text this service put in its own redirect: a link from elsewhere must not be
        # able to speak in the page's voice.
        if not hmac.compare_digest(q.get("sig", [""])[0].encode(),
                                   result_sig(ctx, result, rid).encode()):
            result = ""
        # The result goes under the card it belongs to; only an unplaceable one shows at the top.
        lists, placed = render_lists(ctx, result, rid)
        try:  # bellhop proposals wait here too: an update comes from a timer, so nobody sends its link
            # A short wait: the worker does one thing at a time, and this page must not hang on it.
            status, waiting = ctx["approval_rpc"](dict(peer=peer_ip(self), op="pending", session=current), timeout=3)
        except (ValueError, OSError):
            status, waiting = 503, None
        approvals = ""
        if status != 200 or not isinstance(waiting, list):
            approvals = ('<p class="flag" role="alert">Could not load route and tool approvals. '
                         f'<a href="{html.escape(ctx["prefix"])}/">Refresh requests</a> to try again.</p>')
        elif waiting:
            def line(p):
                # Like every card on these pages: the name as the heading, the facts as rows with
                # a line between them, and the main button under them at the right.
                s, e = p["spec"], html.escape
                if "mcp" in s:
                    name = "route " + s["mcp"]
                    rows = [("Tools", e((f'{s["total"]} to approve' if s["first"] else
                                         f'{s["added"]} added, {s["removed"]} removed')
                                        + f', {s["can_change"]} can change data'))]
                elif "code" in s:
                    name = "broker" if s["code"] == "broker" else p["node"]
                    rows = [("Update", e(f'ValetKey {s["from"][:7] or "(not known)"} to {s["to"][:7]}'))]
                elif "bellhop" not in s:
                    name = "API route " + s.get("join",s.get("name",""))
                    rows = [("Requested by",e(p["node"])),("Provider",e(s["upstream"]))]
                elif s["bellhop"] == "update":
                    name, rows = p["node"], [("Update", e(f'{s["tool"]} {s["from"]} to {s["to"]}'))]
                elif s["bellhop"] == "install":
                    name, rows = p["node"], [("Requested by", e(s["asker"])),
                                             ("Install", f'<code>{e(s["source"])}</code>')]
                else:
                    name, rows = p["node"], [("Requested by", e(s["asker"])),
                                             ("Command", f'<code>{e(" ".join([s["tool"], *s["words"]]))}</code>'
                                              + (" with the project folder" if s.get("project") else ""))]
                # The label says which card a "Review" belongs to when a screen reader lists the links.
                return (f'<li><div class="head"><span class="name">{e(name)}</span></div><dl class="spec">'
                        + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows)
                        + f'</dl><div class="actions"><a class="button" aria-label="Review {e(name)}" '
                        f'href="{e(ctx["prefix"])}/approve/{p["id"]}">Review</a></div></li>')
            approvals = "<h2>Waiting for your approval</h2><ul>" + "".join(map(line, waiting)) + "</ul>"
        data = self.approval_call(who,op="owner-jobs",session=current,body={"action":"inbox"})
        if data is None:
            return
        empty = not (data.get("communication_error") or data.get("enrollment_error") or approvals or lists
                     or any(row["state"] == "pending" for row in data["jobs"]))
        lists = inbox.render(ctx, current, data, approvals=approvals, credentials=lists)
        if empty:
            lists = empty_state("Nothing is waiting", "You have no pending decisions.") + lists
        if self.headers.get("X-Broker-Workloads") == "pass":
            lists = f'<p><a href="{html.escape(ctx["prefix"])}/workloads">Agent access and history</a></p>' + lists
        parts = {"pending": lists, "result": (
            result_note(result) if result and not placed else "")}
        template = self.owner_template(who, current)
        template = template.replace("Credential entry", "Requests").replace("<main>", '<main class="requests">')
        text = re.sub(r"\{\{(pending|result)\}\}", lambda m: parts[m.group(1)], template)
        self.send_bytes(200, text.encode(), "text/html; charset=utf-8")
        self.audit(who, "entry", 200)


AUTH_FORMATS = {"bearer": "Bearer {}", "basic": "Basic {}"}  # a proposed route names its format


def oauth_sig(ctx, rid):
    """Ties a Sign in link to this page, so no other site can start a sign-in."""
    return hmac.digest(ctx["page_token"].encode(), f"oauth/{rid}".encode(), "sha256").hex()


def noted_app(ctx, rid):
    """The owner's own app noted for a sign-in request in the last ten minutes, or None. Older
    ones, and all but the last twenty, are forgotten here."""
    apps, now = ctx["oauth_apps"], ctx["clock"]()
    for old in [k for k, a in list(apps.items()) if a["until"] <= now] + list(apps)[:-20]:
        apps.pop(old, None)
    return apps.get(rid)


def auth_label(header, auth, query="", prefix=""):
    """How a route sends its key, in words: "Bearer token", "Basic (stored value)", "X-Api-Key header"."""
    if query or prefix:
        return (f"the query parameter {query} of the address" if query else
                f"part of the address: {prefix.replace('{}', '<key>')}")
    aws = sigv4.scope(auth)
    if aws and not sigv4.role(auth):
        return (f"signature made by the broker with the stored key ({aws[1]} in {aws[0]}), the way S3-compatible "
                "storage takes it; the stored secret itself is never sent")
    if aws:
        return (f"AWS signature made by the broker as the role {sigv4.role(auth)} ({aws[1]} in {aws[0]}); "
                "the stored key only fetches that role and is never sent to the service")
    if minted.scope(auth):
        return minted.label(auth)
    if header.lower() == "authorization":
        scheme = auth.replace("{}", "").strip()
        return {"Bearer": "Bearer token", "Basic": "Basic (stored value)", "": "Authorization header"}.get(
            scheme, f"{scheme} token")
    return f"{header} header"


GROUPS = (("read", "Read only"), ("change", "Write"),
          ("delete", "Can change or delete (or not labelled)"))
CHECK_PILL = {"ok": ("active", "Signed in"), "refused": ("bad", "Key refused"),
              "not-tested": ("", "Not tested"), "error": ("bad", "Could not check")}


def confirmation_mark(rejected=False):
    """One decorative, animated mark for full-page and inline outcomes."""
    path = "M8.5 8.5l7 7m0-7l-7 7" if rejected else "M7.5 12.5l3 3 6-7"
    return (f'<svg class="mark{" no" if rejected else ""}" viewBox="0 0 24 24" aria-hidden="true">'
            f'<circle cx="12" cy="12" r="10"/><path d="{path}"/></svg>')


def confirmation_content(ctx, message, hint="", rejected=False):
    """Seal content below its heading. Message and hint are already escaped HTML."""
    return (confirmation_mark(rejected) + f'<p>{message}</p>'
            f'<a class="button" href="{html.escape(ctx["prefix"])}/">Done</a>'
            + (f'<p class="hint">{hint}</p>' if hint else ""))


def render_access_page(ctx, r, template):
    # Its heading lives inside the confirmation section, above the separate access details.
    return (template.replace("<h1>Credential entry</h1>", "")
            .replace("Credential entry", "Key stored").replace("{{result}}", "")
            .replace("{{pending}}", render_access(ctx, r)))


def render_access(ctx, r):
    """The confirmation page: where the key is, which routes use it, and what each one opens."""
    e, a = html.escape, r.access or {}
    if r.flags.get("kind"):
        message = f'<b class="id">{e(r.name)}</b> was verified and stored.'
        if a.get("expires"):
            message += f' Expires on {e(a["expires"])}.'
        result = '<section class="seal"><h1>Credential stored</h1>' + confirmation_content(ctx, message) + '</section>'
        if a.get("public"):
            result += ('<h2>Install the public key</h2><p>Give this line to the destination administrator '
                       'for the intended account. Command approval remains separate.</p>'
                       f'<textarea readonly aria-label="SSH public key" spellcheck="false">{e(a["public"])}</textarea>')
        return result
    routes = a.get("routes") or []
    expires = e(a["expires"]) if a.get("expires") else "Never"
    # With routes the expiry is the first row of each card; without, it stays in the sentence.
    tail = "" if routes else (f" It expires on {expires}." if a.get("expires") else " It does not expire.")
    message = f'<b class="id">{e(r.name)}</b> is in the vault, in the {e(r.org)} org.{tail}'
    out = ['<section class="seal" aria-labelledby="stored-title"><h1 id="stored-title">Key stored</h1>'
           + confirmation_content(ctx, message) + '</section>',
           "<h2>What agents can do with it</h2>"]
    if a.get("error"):
        out.append(f'<p class="check">{e(a["error"])}</p>')
    elif not routes:
        out.append('<p class="check">No route uses this key yet, so no agent can use it. It becomes '
                   'usable when you approve a route request or add a route on the broker.</p>')
    for rt in routes:
        cls, label = CHECK_PILL.get(rt.get("check"), ("", "Not tested"))
        rows = [("Expires", expires),
                ("Machines", "".join(f'<span class="chip">{e(n)}</span>' for n in rt["nodes"])),
                ("Address", f'<code>{e(rt["upstream"])}</code>'),
                ("Methods", "".join(f'<span class="chip">{e(m)}</span>' for m in rt["methods"])),
                ("Paths", "".join(f"<code>{e(p)}</code><br>" for p in rt["paths"])
                 + '<span class="hint">and everything under them</span>')]
        card = [f'<li><div class="head"><span class="name">{e(rt["name"])}</span>'
                f'<span class="pill {cls}">{e(label)}</span></div>']
        # What the check found, right under the route's name; then the route's facts; then the tools.
        if rt.get("detail"):
            card.append(f'<p class="meta">{e(rt["detail"])}</p>')
        tools = rt.get("tools") or []
        if rt.get("check") == "ok":
            server = f' ({e(rt["server"])})' if rt.get("server") else ""
            card.append(f'<p class="meta">The MCP server{server} accepted the key and lists '
                        f'{len(tools)} tool{"" if len(tools) == 1 else "s"}. The server labels its own tools; '
                        'treat the groups as its claim, not a guarantee. No tool was run.</p>')
        card.append('<dl class="spec">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows) + "</dl>")
        if rt.get("check") == "ok":
            for key, title in GROUPS:
                group = [t for t in tools if t.get("group") == key]
                if group:
                    items = "".join(f'<li><code>{e(t["name"])}</code>'
                                    + (f'<span class="hint">{e(t["description"])}</span>' if t["description"] else "")
                                    + "</li>" for t in group)
                    card.append(f'<details class="tools {key}"{" open" if key != "read" else ""}>'
                                f'<summary>{title} ({len(group)})</summary><ul>{items}</ul></details>')
        card.append("</li>")
        out.append("<ul>" + "".join(card) + "</ul>")
    out.append(f'<p><a class="back" href="{e(ctx["prefix"])}/">Back to requests</a></p>')
    return "\n".join(out)


def result_note(result):
    """A result line for the page. A refusal starts with "Error <code>:" and is shown as one."""
    bad = result.startswith("Error ")
    if bad:
        return f'<p class="result bad" role="alert">{html.escape(result)}</p>'
    return ('<div class="result success" role="status">' + confirmation_mark()
            + f'<p>{html.escape(result)}</p></div>')


def result_sig(ctx, result, rid):
    return hmac.new(ctx["page_token"].encode(), f"{rid}\0{result}".encode(), "sha256").hexdigest()


def timer(left, lead="expires in ", over="expired"):
    """A countdown the page's script keeps running, ending in `over`. Without the script it
    shows the time at load."""
    left = max(0, int(left))
    h, m = left // 3600, left % 3600 // 60
    text = f"{h} h {m} min" if h else f"{m}:{left % 60:02d}"
    return (f'<span class="timer" role="timer" data-left="{left}" data-lead="{html.escape(lead)}" '
            f'data-over="{html.escape(over)}">{html.escape(lead)}{text}</span>')


def age_text(seconds):
    """How long ago, in the coarsest unit that is at least one: 12 min ago, 3 hr ago, 2 d ago."""
    s = max(0, int(seconds))
    if s < 3600:
        return f"{s // 60} min ago"
    if s < 86400:
        return f"{s // 3600} hr ago"
    return f"{s // 86400} d ago"


def empty_state(title, hint):
    return ('<section class="empty-state" aria-labelledby="empty-title">'
               '<svg viewBox="0 0 24 24" aria-hidden="true">'
               '<path d="M3 9h8.5a2.5 2.5 0 1 0-2.5-2.5"/><path d="M3 13h12a2.5 2.5 0 1 1-2.5 2.5"/><path d="M5 17h3.5"/>'
               '<path d="M15.5 10c.3-2.7 2.1-4.3 5.5-4.5-.1 3.3-2.1 4.8-5.5 4.5Z"/><path d="M15.5 10l3-2.5"/></svg>'
            f'<h2 id="empty-title">{html.escape(title)}</h2>'
            f'<p>{html.escape(hint)}</p></section>')


def credential_fields(r, fid):
    kind = r.flags.get("kind")
    missing = r.flags.get("missing", ["value"])

    def area(name, title, hint, optional=False, *, single=False):
        if name in ("value", "private") and name not in missing:
            return f'<p class="check">{title} already stored. It will stay unchanged.</p>'
        ident = fid if name == "value" else fid + "-" + name
        attrs = (f'id="{ident}" name="{name}" {"" if optional else "required "}autocomplete="off" '
                 f'spellcheck="false" autocapitalize="off" aria-describedby="{ident}-hint"')
        field = (f'<input type="password" {attrs}>' if single else f'<textarea {attrs}></textarea>')
        return (f'<div class="material"><label for="{ident}">{title}{" (optional)" if optional else ""}</label>'
                f'{field}'
                f'<div class="file-tools" hidden><button type="button" class="quiet choose">Choose file</button>'
                f'<button type="button" class="quiet unmask" aria-controls="{ident}" aria-pressed="false">Show</button>'
                '<button type="button" class="quiet reset-field">Clear</button></div>'
                f'<p id="{ident}-hint" class="hint">{hint}</p><p role="status" class="meta file-status"></p></div>')

    if kind == "ssh-key":
        return (area("value", "SSH private key", "Use an unencrypted OpenSSH key, including the boundary lines.")
                + area("public", "SSH public key", "Leave blank to derive it, or supply a .pub file to check the pair.", True))
    if kind in material.CERTS:
        fields = area("value", "Certificate", "Paste or import the PEM leaf certificate.")
        if "value" in missing:
            fields += area("chain", "Intermediate certificates", "Use one PEM file, nearest issuer first.", True)
        if kind == "certificate-bundle":
            fields += area("private", "Private key", "Use an unencrypted PEM key matching the certificate.")
        return fields
    if r.field == "notes":
        return area("value", "JSON credential" if kind == "json" else "Value", "Paste the full text or drop one file here.")
    return area("value", "Value", "Type a value or import one line of text.", single=True)


def render_lists(ctx, result="", rid=""):
    """(html, placed): the lists, and whether `result` was shown under request `rid`."""
    e, prefix, token = html.escape, html.escape(ctx["prefix"]), html.escape(ctx["page_token"])
    now = ctx["clock"]()
    hidden = f'<input type="hidden" name="token" value="{token}">'
    expiry = default_expiry(now)
    tomorrow = (datetime.date.fromtimestamp(now) + datetime.timedelta(days=1)).isoformat()
    out = []
    pending = ctx["store"].pending()
    note = result_note(result) if result else ""
    placed = False
    # A request just stored or replaced is no longer pending; its card stays, in its old
    # place, carrying the result, so the answer appears where the button was pressed.
    done = ctx["store"].get(rid) if result and rid else None
    cards = sorted(pending + ([done] if done and done.status != "pending" else []),
                   key=lambda r: r.created)
    if cards:
        out.append("<h2>Credential requests</h2><ul>")
    for r in cards:
        if r.status != "pending":
            ok = " active" if r.status in ("stored", "replaced") else ""
            out.append(f'<li id="credential-{e(r.id)}"><div class="head"><span class="name">{e(r.name)}</span>'
                       f'<span class="pill{ok}">{e(r.status.capitalize())}</span></div>'
                       f'<p class="meta">In the {e(r.org)} org.</p>{note}</li>')
            placed = True
            continue
        # Who asked and for what, as labelled parts: each value stands out from its label.
        where = " · ".join(f'{k} <b>{e(v)}</b>' for k, v in (("Requested by", r.requester), ("Org", r.org),
                                                               ("Project", r.project)) if v)
        # How to enter the value belongs under the field, not with who asked.
        how = ("" if r.field == "notes" else
               "Paste the key as it is; it is stored for Basic auth." if r.encode == "basic" else
               "Enter the user name, a colon and the password (name:password); it is stored for Basic auth. "
               "Where the service wants no user name, start with the colon."
               if r.encode == "basic-pair" else "")
        flags = ""
        twin = next((o.name for o in pending if o.id != r.id and o.org == r.org
                     and (o.name == r.name or one_segment_apart(o.name, r.name))), None)
        if twin:
            flags += f'<p class="flag">Similar request waiting: {e(twin)}</p>'
        if r.flags.get("near_duplicate"):
            flags += f'<p class="flag">Similar existing item: {e(r.flags["near_duplicate"])}</p>'
        # Any waiting request can be dropped here; nothing is stored or deleted. A form of its own:
        # a value already typed is never sent with it.
        drop = f'<button type="submit" class="quiet" form="rm-{e(r.id)}">Ignore</button>'
        drop_form = (f'<form id="rm-{e(r.id)}" method="post" action="{prefix}/remove">'
                     f'<input type="hidden" name="id" value="{e(r.id)}">{hidden}</form>')
        if r.flags.get("names_unavailable"):
            flags += '<p class="flag">Could not check existing names.</p>'
        if r.result:
            flags += f'<p class="flag">Last attempt: {e(r.result)}</p>'
        if r.oauth:  # nothing to paste: the owner signs in at the service itself
            host = urllib.parse.urlsplit(r.oauth).hostname or ""
            app, i = noted_app(ctx, r.id), e(r.id)
            using = (f'<p class="hint">Signs in with your app <b class="id">{e(app["client_id"])}</b>.</p>'
                     if app else "")
            asked = r.id == rid and "registered by hand" in result
            own_app = (
                f'<details class="tools"{" open" if asked else ""}><summary>Use an app you registered</summary>'
                f'<form method="post" action="{prefix}/oauth-app"><input type="hidden" name="id" value="{i}">{hidden}'
                '<p class="hint">For a service that registers no app by itself. Register one in the service\'s '
                'developer settings, often called an OAuth app or client, with this callback address:</p>'
                f'<p><code>{e(ctx["public_url"])}/oauth/callback</code></p>'
                f'<label for="ci-{i}">Client ID</label><input id="ci-{i}" class="text" type="text" name="client_id" '
                'required autocomplete="off" autocapitalize="off" spellcheck="false">'
                f'<label for="cs-{i}">Client secret, if the service gave one</label>'
                f'<input id="cs-{i}" type="password" name="client_secret" autocomplete="off">'
                f'<label for="sc-{i}">Scopes, if the service\'s guide names them</label><input id="sc-{i}" class="text" '
                'type="text" name="scope" autocomplete="off" autocapitalize="off" spellcheck="false">'
                '<p class="hint">Stored in the vault with the sign-in. Signing in again later uses the stored '
                'app unless you enter another.</p>'
                '<div class="actions"><button type="submit" class="quiet">Use this app</button></div></form></details>')
            out.append(
                f'<li id="credential-{e(r.id)}"><div class="head"><span class="name">{e(r.name)}</span></div>'
                f'<p class="meta who">{where}</p>'  # who asks, then how long it has waited
                f'<p class="meta age">{e(age_text(now - r.created))} · {timer(r.created + EXPIRE_AFTER - now)}</p>'
                f'<p class="purpose">{e(r.purpose)}</p>{flags}'
                f'<p class="check">You sign in at <b class="id">{e(host)}</b> with your own account. Continue '
                'only if that is the service you expect. The broker keeps the token and renews it; '
                f'agents never see it.</p>{using}'
                f'<div class="actions main">{drop}<a class="button" href="{prefix}/oauth/start/{e(r.id)}'
                f'?sig={oauth_sig(ctx, r.id)}">{"Sign in again" if r.replace else "Sign in"}</a></div>'
                f'{drop_form}{note if r.id == rid else ""}{own_app}</li>')
            placed = placed or r.id == rid
            continue
        fid = f"v-{e(r.id)}"
        field = credential_fields(r, fid)
        profile = r.flags.get("ssh_profile")
        if profile:
            worker, alias = e(profile["worker"]), e(profile["alias"])
            flags += (f'<form class="generate" method="post" action="{prefix}/generate">{hidden}'
                      f'<input type="hidden" name="id" value="{e(r.id)}">'
                      f'<h3>Generate a key on {worker}</h3><p>Allow one new Ed25519 key for {alias}. '
                      'Then run this on the trusted server within five minutes. A renewal reminder is set for next year.</p>'
                      f'<code>valetkey ssh {alias} --generate-key {e(r.id)}</code>'
                      '<button type="submit" class="submit">Allow key generation</button></form>'
                      '<h3>Or import an existing pair</h3>')
        if r.flags.get("kind") == "certificate-bundle":
            flags += f'<p class="bundle-items">Certificate in <b>{e(r.name)}</b> · Private key in <b>{e(r.name)}-key</b></p>'
        expiration = ('<p class="hint">Expiry is read from the certificates. Home shows a reminder 30 days ahead.</p>'
                      if r.flags.get("kind") in material.CERTS else
                      f'<label for="x-{e(r.id)}">Expires</label>'
                      f'<div class="expiry"><input id="x-{e(r.id)}" class="date" type="date" name="expires" '
                      f'value="{expiry}" min="{e(tomorrow)}">'
                      '<label class="never"><input type="checkbox" name="never" value="1"> No expiration</label></div>')
        out.append(
            f'<li id="credential-{e(r.id)}"><div class="head"><span class="name">{e(r.name)}</span></div>'
            f'<p class="meta who">{where}</p>'
            f'<p class="meta age">{e(age_text(now - r.created))} · {timer(r.created + EXPIRE_AFTER - now)}</p>'
            f'<p class="purpose">{e(r.purpose)}</p>{flags}'
            f'<form method="post" action="{prefix}/submit">'
            f'<input type="hidden" name="id" value="{e(r.id)}">{hidden}'
            f'{field}' + (f'<p class="hint">{e(how)}</p>' if how else "") + expiration +
            '<p class="working" role="status" hidden>This can take up to 30 seconds. Do not close this page.</p>'
            f'<div class="actions main">{drop}<button type="submit" class="submit" aria-live="polite">'
            f'<span class="spin" aria-hidden="true"></span>'
            f'{"Replace secret" if r.replace else "Store secret"}</button></div></form>'
            f'{drop_form}{note if r.id == rid else ""}</li>')
        if r.id == rid:
            placed = True
    if cards:
        out.append("</ul>")
    vault = {org: ctx["entry"].vault(org) for org in routes_mod.ORGS}
    # A key already asked for again shows once, as the request: not also as expired.
    asked = {(r.name, r.org) for r in pending}
    out.extend(render_expired(ctx, prefix, hidden, vault, now, asked))
    soon = list(renewals(vault, datetime.date.fromtimestamp(now), asked))
    if soon:
        out.append('<h2>Expiring soon</h2><ul id="renewals">')
        for name, org, day in soon:
            out.append(f'<li><b class="name">{e(name)}</b><p class="meta">{e(org)} · Expires {day}</p>'
                       '<p>Arrange renewal before this date. Existing credentials stay unchanged.</p></li>')
        out.append('</ul>')
    suspects = [x for x in ctx["store"].suspects_since() if (x[0], x[1]) not in asked]
    if suspects:
        out.append("<h2>May be expired</h2><ul id='suspects'>")
        for name, org, since in suspects:
            when = console.timestamp(since, "%Y-%m-%d %H:%M %Z")
            out.append(
                f'<li><div class="head"><span class="name">{e(name)}</span></div>'
                f'<p class="meta">In the {e(org)} org. The service refused it on {e(when)}, '
                f'so it may be expired.</p>'
                '<div class="actions main">'  # the main button last: at the right, and on top on a phone
                f'<form method="post" action="{prefix}/ignore">'
                f'<input type="hidden" name="name" value="{e(name)}">'
                f'<input type="hidden" name="org" value="{e(org)}">{hidden}'
                f'<button type="submit" class="quiet">Ignore</button></form>'
                f'<form method="post" action="{prefix}/replace">'
                f'<input type="hidden" name="name" value="{e(name)}">'
                f'<input type="hidden" name="org" value="{e(org)}">{hidden}'
                f'<button type="submit" class="secondary">Replace</button></form></div></li>')
        out.append("</ul>")
    out.extend(render_similar(ctx, prefix, hidden, vault))
    return "\n".join(out), placed


def render_expired(ctx, prefix, hidden, vault, now, asked=()):
    e, cards, today = html.escape, [], datetime.date.fromtimestamp(now)
    for name, org, day in expired_items(ctx["store"], vault, today, asked):
        ago = (today - day).days
        when = "today" if ago == 0 else "1 day ago" if ago == 1 else f"{ago} days ago"
        which = (f'<input type="hidden" name="name" value="{e(name)}">'
                 f'<input type="hidden" name="org" value="{e(org)}">{hidden}')
        cards.append(f'<li><div class="head"><span class="name">{e(name)}</span></div>'
                     f'<p class="meta">In the {e(org)} org. Its expiry date, {day.isoformat()}, passed {when}.</p>'
                     f'<div class="actions main"><form method="post" action="{prefix}/ignore-expired">{which}'
                     f'<input type="hidden" name="date" value="{day.isoformat()}">'
                     '<button type="submit" class="quiet">Ignore</button></form>'
                     f'<form method="post" action="{prefix}/replace">{which}'
                     '<button type="submit" class="secondary">Replace</button></form></div></li>')
    return ["<h2>Expired</h2><ul id='expired'>"] + cards + ["</ul>"] if cards else []


def render_similar(ctx, prefix, hidden, vault):
    """Pairs of stored keys whose names are one word apart, where no route uses at least one of
    them: a likely leftover. The owner keeps both, or keeps one and the other moves to the vault's
    trash; a key a route uses cannot be the one that goes. Backups and names already kept are left
    out of the comparison. Nothing is shown for an org that cannot be asked."""
    e, cards, routes, accepted = html.escape, [], None, ctx["store"].aside("similar")

    def form(action, name, org, cls, label):
        return (f'<form method="post" action="{prefix}/{action}"><input type="hidden" name="name" value="{e(name)}">'
                f'<input type="hidden" name="org" value="{e(org)}">{hidden}'
                f'<button type="submit" class="{cls}">{label}</button></form>')

    bundles = ctx["store"].certificate_bundles()
    for org in routes_mod.ORGS:
        names = sorted(n for n in (vault[org] or ((), {}))[0]
                       if "backup" not in n.split("-") and f"{org}/{n}" not in accepted)
        for i, first in enumerate(names):
            for second in names[i + 1:]:
                if (org, first) in bundles and second == first + "-key":
                    continue
                if not one_segment_apart(first, second):
                    continue
                if routes is None:
                    try:
                        routes = routes_mod.load_routes(ctx["routes_path"])
                    except (OSError, ValueError, routes_mod.RoutesError):
                        return []
                old, new = sorted((first, second), key=len)  # the shorter name first: usually the original
                free = [n for n in (old, new) if not name_cleanup.routes_using(routes, n, org)]
                if not free:
                    continue  # both in use: neither is a leftover, and neither could be removed
                # One row per key: its name with the word that differs marked, what uses it, and its
                # own action at its right. Keep both, the safe choice, closes the card.
                rows = "".join(
                    f'<div><div><span class="name">{marked(n, other)}</span><p class="meta">'
                    + (f'Route <b>{e(", ".join(name_cleanup.routes_using(routes, n, org)))}</b> uses it.' if n not in free
                       else "No route uses it.") + '</p></div>'
                    + (form("remove-key", n, org, "danger", "Move to trash") if n in free else "") + "</div>"
                    for n, other in ((old, new), (new, old)))
                cards.append(
                    f'<li><p class="meta who">Org <b>{e(org)}</b></p><div class="pair">{rows}</div>'
                    '<div class="pair-end"><p class="hint">A key in the trash can be restored in the vault.</p>'
                    + form("ignore-similar", free[-1], org, "quiet", "Keep both") + "</div></li>")
    if not cards:
        return []
    return ['<h2>Similar names</h2><p class="meta">Names one word apart. One of them may be a leftover.</p><ul>'] + cards + ["</ul>"]


def parse_args(argv):
    ap = argparse.ArgumentParser(prog="broker_entry.py")
    for opt in ("--routes", "--entry-config", "--state", "--local-url", "--infra-url",
                "--loopback-secret-file", "--unlock-file", "--bw-env-file", "--org-ids"):
        ap.add_argument(opt, required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--public-prefix", default="/entry", help="path the front door serves us under")
    return ap.parse_args(argv)


def qr_png(uri):
    # qrencode reads stdin. No seed in argv, a file, a URL request or a third-party QR service.
    return subprocess.run(["/usr/bin/qrencode", "-t", "PNG", "-s", "4", "-o", "-"],
                          input=uri.encode(), capture_output=True, check=True, timeout=5).stdout


def build_server(args, **overrides):
    """Configured, not yet serving. Overrides (tests): whois, clock, audit_out."""
    if not isinstance(args, argparse.Namespace):
        args = parse_args(args)
    routes = routes_mod.load_routes(args.routes)  # fail fast on a broken routes file
    entry_conf = routes_mod.load_entry_config(args.entry_config)
    routes.validate_owners(entry_conf.owner_nodes)
    with open(args.org_ids) as f:
        org_ids = json.load(f)
    for org in routes_mod.ORGS:
        if org not in org_ids or "org_id" not in org_ids[org] or "collections" not in org_ids[org]:
            raise SystemExit(f"org ids file lacks {org}")
    with open(args.loopback_secret_file) as f:
        secret = f.read().strip()
    if not secret:
        raise SystemExit("loopback secret file is empty")
    bw_env = {k: v for k, v in read_env_file(args.bw_env_file).items() if k != "BW_SESSION"}
    with open(PAGE) as f:
        template = f.read()
    template = (template.replace("{{navigation}}", console.header(html.escape(args.public_prefix.rstrip("/")), ""))
                        .replace("{{theme}}", console.THEME).replace("{{digits}}", console.DIGITS))

    def hashes(tag, *extra):
        # Hash only bundled sources, never HTML populated with request data.
        blocks = re.findall(f"<{tag}>(.*?)</{tag}>", template, re.S)
        return " ".join("'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
                        for s in (*blocks, *extra))

    styles = hashes("style", connections.STYLE, home.STYLE, workload_page.STYLE, settings_page.STYLE)
    csp = ("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
           f"script-src {hashes('script', settings_page.SCRIPT, console.TIMEOUT_SCRIPT)}; style-src {styles}")
    clock = overrides.pop("clock", time.time)
    store = RequestsStore(Path(args.state), clock=clock)
    ctx = {
        "store": store,
        "entry": Entry(store, org_ids, {"local": args.local_url, "infra": args.infra_url}, secret,
                       args.unlock_file, bw_env, clock),
        "owners": set(entry_conf.owner_nodes),
        "agent_nodes": set(routes.agent_nodes),
        "ssh_workers": set(routes.trusted_value_nodes),
        "csp": csp,
        "approval_front": approval_rpc.front_key(),
        "qr_png": qr_png,
        "approval_rpc": approval_rpc.request,
        "whois": overrides.pop("whois", None) or Whois(),
        "clock": clock,
        "loopback_secret": secret,
        "page_token": secrets.token_urlsafe(32),
        "prefix": args.public_prefix.rstrip("/"),
        "template": template,
        "routes_path": args.routes,
        "access_check": access_check.check,
        "public_url": f"https://{entry_conf.tailnet_name}{args.public_prefix.rstrip('/')}",
        "oauth_pending": {},  # sign-ins under way: ticket -> what finishing needs; memory only
        "oauth_apps": {},  # an owner's own app, noted for the sign-in that follows: request id -> app; memory only
    }
    ctx.update(overrides)
    return BrokerServer((args.bind, args.port), Handler, ctx)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    srv = build_server(args)
    # The install marker is consumed once, after configuration passed validation.
    # The entry service already owns the vault writer lock and relocks the CLI.
    threading.Thread(target=name_cleanup.run_pending, args=(srv.ctx, args.state),
                     name="name-cleanup", daemon=True).start()
    host, port = srv.server_address[:2]
    print(f"valetkey-broker-entry listening on {host}:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
