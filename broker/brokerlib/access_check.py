"""What a key just stored opens: the routes that use it and, for an MCP server, its tools.

valetkey-broker-entry runs this right after the owner stores a value, with that value still in memory.
The value goes only to each route's own upstream, in the route's own auth header, the same way
the broker would send it. Only route facts, tool names, labels and short descriptions are kept.

No tool is ever called: a call could change or delete data or spend money. The read/write grouping
comes from the server's own tool annotations, which are hints the server chose to give.
"""
import http.client
import json
import re
import ssl
import urllib.parse

from . import minted, sigv4

TIMEOUT = 8
MAX_BODY = 2 << 20
MAX_PAGES = 10
MAX_TOOLS = 300
PROTOCOL = "2025-06-18"


def looks_like_mcp(route, path):
    """Only these get an MCP handshake: posting JSON-RPC to any other POST endpoint could act."""
    host = urllib.parse.urlsplit(route.upstream).hostname or ""
    return host.startswith("mcp.") or "mcp" in path.split("/")


def https(host):
    return http.client.HTTPSConnection(host, 443, timeout=TIMEOUT, context=ssl.create_default_context())


def check(routes, org, item, value, connect=https):
    """{"routes": [...]}: every [api.*] route of org that uses item, each with its probe result."""
    out = []
    for r in sorted(routes.api.values(), key=lambda r: r.name):
        if r.infisical_report or r.github_repo:
            continue
        if r.org != org or item not in (r.item, *r.also.values(),
                                        *([r.item[:-len("/notes")]] if minted.in_notes(r.auth) else [])):
            continue
        entry = {"name": r.name, "nodes": list(r.nodes), "upstream": r.upstream,
                 "methods": list(r.methods), "paths": list(r.paths)}
        entry.update(probe(r, value, connect))
        out.append(entry)
    return {"routes": out}


def probe(route, value, connect):
    aws = None
    if route.also or route.ca or route.own_port:
        # shortcut: one value is in hand here and the check connects to public services only;
        # the read service's daily look at the tools covers these routes
        return {"check": "not-tested", "detail": "This route sends more than one key, or its service is on your "
                "own network, so the key was not tested here."}
    if sigv4.scope(route.auth) and not sigv4.role(route.auth):
        # shortcut: the stored key signs each request and no harmless request fits every service;
        # only the key's form is checked here, and the first call tests the rest
        return ({"check": "not-tested", "detail": "The key has the right form. The broker signs each request "
                 "with it, so the first request tests it."} if sigv4.split_key(value, own=True) else
                {"check": "refused", "detail": "Not a key in the form <access key ID>:<secret access key>."})
    if sigv4.scope(route.auth):  # the key's one job is to get the route's role: ask for it
        try:
            aws = sigv4.assume_role(route.auth, value, connect, route.name)[:3]
        except ValueError:
            return {"check": "refused", "detail": "Not an AWS key in the form <access key ID>:<secret access key>."}
        except sigv4.Refused as e:
            return {"check": "refused", "detail": f"AWS did not give the route's role ({e.code or 'no reason given'}). "
                    + ("It refused the key." if e.bad_key else "The key's user must be allowed to assume that role.")}
        except (OSError, http.client.HTTPException):
            return {"check": "error", "detail": "Could not reach AWS to check the key."}
    fetched = False
    if minted.scope(route.auth):  # the item's one job is to fetch the route's token: ask for one
        try:
            value, fetched = minted.mint(route.auth, value, connect)[0], True
        except ValueError as e:
            return {"check": "refused", "detail": f"The stored value is {e}."}
        except minted.Refused as e:
            return {"check": "refused", "detail": f"The token service gave no token ({e.code})."}
        except (OSError, http.client.HTTPException):
            return {"check": "error", "detail": "Could not reach the token service to check the key."}
    paths = [p for p in route.paths if looks_like_mcp(route, p)]
    if "POST" not in route.methods or not paths:
        return {"check": "not-tested", "detail": ("AWS accepted the key and gave the route's role. " if aws else
                                                  "The token service accepted the key and gave a token. " if fetched else "")
                + "Not an MCP server, so " + ("nothing more" if aws or fetched else "the key") + " was tested here."}
    try:
        return redact(Session(route, paths[0], value, connect, aws).tools(), value)
    except Refused as e:
        return {"check": "refused", "detail": f"AWS gave the route's role, but the service refused it (HTTP {e.status}): "
                "the role's policy must allow this." if aws else f"The service refused the key (HTTP {e.status})."}
    except NotMcp:
        return {"check": "not-tested", "detail": "No MCP server answered at this address."}
    except (OSError, http.client.HTTPException, ValueError):
        return {"check": "error", "detail": "Could not reach the service to check the key."}


class Refused(Exception):
    def __init__(self, status):
        self.status = status


class NotMcp(Exception):
    pass


class Session:
    def __init__(self, route, path, value, connect, aws=None, also=None):
        parts = urllib.parse.urlsplit(route.upstream)
        self.host, self.path, self.connect = parts.hostname, path, connect
        # An AWS route has no fixed header: each request is signed as the route's role (see sigv4.py).
        # `aws` is that role's (access key ID, secret access key, session token).
        self.aws, self.scope = aws, sigv4.scope(route.auth)
        placed = {}
        if not self.aws:  # the key in its header, its query parameter or the path
            self.path, placed = route.place(value, path, "", {})
        self.headers = {**placed, **(also or {}),
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "User-Agent": "valetkey-access-check"}
        self.next_id = 0

    def call(self, method, params=None, notify=False):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            self.next_id += 1
            body["id"] = self.next_id
        conn = self.connect(self.host)
        payload, target, headers = json.dumps(body).encode(), self.path, self.headers
        if self.aws:
            target, headers = sigv4.sign("POST", self.host, self.path, "", headers, payload, *self.aws[:2],
                                         *self.scope, token=self.aws[2])
        try:
            conn.request("POST", target, payload, headers)
            resp = conn.getresponse()
            if resp.status in (401, 403):
                raise Refused(resp.status)
            if notify:
                return None
            if resp.status != 200:
                raise NotMcp()
            session = resp.getheader("Mcp-Session-Id")
            if session and re.fullmatch(r"[\x21-\x7e]{1,256}", session):
                self.headers["Mcp-Session-Id"] = session
            kind = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
            reply = self.read(resp, kind, body["id"])
        finally:
            conn.close()
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            raise NotMcp()
        if "error" in reply:
            raise NotMcp()
        return reply.get("result")

    def read(self, resp, kind, rid):
        if kind == "application/json":
            data = resp.read(MAX_BODY + 1)
            if len(data) > MAX_BODY:
                raise ValueError("reply too large")
            try:
                return json.loads(data)
            except ValueError:
                raise NotMcp()
        if kind != "text/event-stream":
            raise NotMcp()
        seen = 0
        while seen <= MAX_BODY:  # the first event that answers our id; the stream may stay open
            line = resp.readline(MAX_BODY)
            if not line:
                raise NotMcp()
            seen += len(line)
            if line.startswith(b"data:"):
                try:
                    msg = json.loads(line[5:])
                except ValueError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == rid:
                    return msg
        raise ValueError("reply too large")

    def tools(self):
        init = self.call("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                        "clientInfo": {"name": "valetkey-access-check", "version": "1"}})
        if not isinstance(init, dict) or "protocolVersion" not in init:
            raise NotMcp()
        self.headers["MCP-Protocol-Version"] = str(init["protocolVersion"])[:32]
        self.call("notifications/initialized", notify=True)
        server = init.get("serverInfo") if isinstance(init.get("serverInfo"), dict) else {}
        tools, cursor = [], None
        for _ in range(MAX_PAGES):
            try:
                page = self.call("tools/list", {"cursor": cursor} if cursor else {})
            except NotMcp:  # signed in, but it lists no tools (or no more of them)
                break
            if not isinstance(page, dict):
                break
            for t in page.get("tools") or []:
                if isinstance(t, dict) and isinstance(t.get("name"), str) and len(tools) < MAX_TOOLS:
                    tools.append(tool(t))
            cursor = page.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                break
        return {"check": "ok", "server": str(server.get("name") or "")[:100], "tools": tools}


def tool(t):
    """Name, a short description and the group its annotations put it in.

    MCP's defaults: readOnlyHint false, destructiveHint true. So an unlabelled tool counts as
    one that may change or delete, never as read only."""
    notes = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
    if notes.get("readOnlyHint") is True:
        group = "read"
    elif notes.get("destructiveHint") is False:
        group = "change"
    else:
        group = "delete"
    words = " ".join(str(t.get("description") or "").split())
    return {"name": t["name"][:120], "description": words[:200], "group": group}


def redact(result, value):
    """A key echoed back by a server must not reach the page: drop it and its parts."""
    secrets = [value] + [p for p in re.split(r"[:\s]", value) if len(p) >= 8]
    def clean(s):
        for x in secrets:
            if x:
                s = s.replace(x, "[hidden]")
        return s
    result["server"] = clean(result.get("server", ""))
    for t in result.get("tools", []):
        t["name"], t["description"] = clean(t["name"]), clean(t["description"])
    return result
