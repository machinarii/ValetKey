"""Optional org-local Infisical source for fixed, read-only JSON endpoints."""
import http.client
import json
import re
import ssl
import tomllib
from urllib.parse import urlencode

from . import minted
from .bwclient import BwError
from .routes import match_item

LIMIT = 256 * 1024


def require(ok):
    if not ok:
        raise ValueError("invalid provider binding or response")


def fetch(connection, method, path, body=None, token=None):
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        require(response.status == 200 and response.getheader("Content-Type", "").split(";")[0] == "application/json")
        raw = response.read(LIMIT+1)
        require(len(raw) <= LIMIT)
        return json.loads(raw)
    finally:
        connection.close()


def value(data):
    require(isinstance(data, str) and re.fullmatch(r"[!-~]{1,8192}", data))
    return data


class Provider:
    def __init__(self, cfg, routes, source, connect):
        self.source, self.connect = source, connect
        self.location = {k: cfg[k] for k in ("projectId", "environment", "secretPath")}
        self.bindings = cfg["bindings"]
        require(set(self.bindings) == {r.name for r in routes.api.values() if r.infisical_report})
        for name, spec in self.bindings.items():
            r = routes.api[name]
            require(set(spec) == {"upstream", "item", "path", "secret", "auth"}
                    and spec["upstream"] == r.upstream and spec["item"] == r.item
                    and spec["auth"] == r.auth and r.auth_header == "Authorization"
                    and (r.auth == "Bearer {}" or (minted.scope(r.auth) and r.auth.startswith("client-credentials:")))
                    and r.paths == [spec["path"]] and r.methods == ["GET"]
                    and re.fullmatch(r"/[A-Za-z0-9_/-]+", spec["path"])
                    and re.fullmatch(r"[A-Za-z0-9_-]+", spec["secret"])
                    and not (r.oauth or r.also or r.query or r.prefix or r.model or r.tools is not None))

    def resolve(self, name):
        auth = fetch(self.connect(), "POST", "/api/v1/auth/universal-auth/login", self.source())
        path = "/api/v4/secrets/" + self.bindings[name]["secret"] + "?" + urlencode(self.location)
        result = fetch(self.connect(), "GET", path, token=value(auth["accessToken"]))
        return value(result["secret"]["secretValue"])


def configured(org, routes, ca, cache):
    if not any(r.infisical_report for r in routes.api.values()):
        return None
    with open(f"/etc/valetkey-broker/provider-{org}.toml", "rb") as f:
        cfg = tomllib.load(f)
    require(re.fullmatch(minted.HOST, cfg["host"]) and ca)
    identity = "infisical-identity-" + org
    for table in (routes.api, routes.values):
        for r in table.values():
            require(all(ref.split("/")[0] != identity for ref in (r.item, *getattr(r, "also", {}).values())))
    require(not any(match_item(identity, r.items) for r in routes.projects.values()))

    def source():
        return {"clientId": cfg["clientId"], "clientSecret": value(cache.get(identity))}

    return Provider(cfg, routes, source, lambda: http.client.HTTPSConnection(
        cfg["host"], timeout=10, context=ssl.create_default_context(cafile=ca)))


def report(handler, who, route, rest, query, body, connect):
    """A fixed database view or report. No query language, client headers or upstream errors."""
    ctx = handler.server.ctx
    if handler.command != "GET" or body or query or rest != route.paths[0]:
        return handler.deny(who, route.name, 403, "only the configured report is available")
    if not ctx["limiter"].take(who):
        return handler.deny(who, route.name, 429, "rate limited")
    try:
        secret = ctx["provider"].resolve(route.name)
        token = ctx["minted"].token(route.name, route.auth, secret) if minted.scope(route.auth) else secret
        target, _ = route.place(value(token), rest, "", {})
        result = fetch(connect(ctx, route, 15), "GET", target, token=token)
        require(isinstance(result, (list, dict)))
        data = json.dumps(result, allow_nan=False).encode()
        require(len(data) <= LIMIT and all(json.dumps(s)[1:-1].encode() not in data for s in (secret, token)))
    except (BwError, ValueError, KeyError, TypeError, OSError, RecursionError, http.client.HTTPException, minted.Refused):
        return handler.deny(who, route.name, 502, "report unavailable")
    handler.audit(who, route.name, 200)
    handler.send_bytes(200, data, "application/json")
