"""Load and validate /etc/valetkey-broker/routes.toml and entry.toml."""
import hashlib
import json
import os
import re
import time
import urllib.parse
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import github, minted, sigv4

ORGS = ("local", "infra")
NAME_RE = re.compile(r"\A[a-z0-9]+(-[a-z0-9]+)*\Z")
PROJECT_NAME_RE = re.compile(r"\A[a-z0-9]+(-[a-z0-9]+)*-(dev|qa|prod)\Z")
BACKUP_RE = re.compile(r"-backup-[0-9]{8}(-[0-9]{6})?\Z")  # the time since 0.7.3; older backups have the date only
ROUTE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")
RESERVED_ROUTES = ("value", "check", "refresh", "names", "v1", "backups")
PATTERN_RE = re.compile(r"\A(\*-)?[a-z0-9-]+\Z")
TOOL_NAME_RE = re.compile(r"\A[A-Za-z0-9_.:/-]{1,128}\Z")
HEADER_RE = re.compile(r"\A[A-Za-z0-9-]{1,64}\Z")
# Headers the broker or the connection sets: a key never goes in one of these.
NOT_KEY_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection", "upgrade"}


class RoutesError(Exception):
    pass


def tool_limit(value):
    """A route's `tools` setting: None (every tool), "read-only" or a list of MCP tool names."""
    if value is None or value == "read-only":
        return value
    if (isinstance(value, list) and 1 <= len(value) <= 200
            and all(isinstance(t, str) and TOOL_NAME_RE.match(t) for t in value)):
        return sorted(set(value))
    raise RoutesError('tools must be "read-only" or a list of MCP tool names')


def validate_item_name(name, project):
    """Error text for an invalid Vaultwarden item name, or None."""
    if BACKUP_RE.search(name):
        return "name ends in -backup-YYYYMMDD-HHMMSS, which is reserved for replaced items"
    if project is not None:
        if not PROJECT_NAME_RE.match(name):
            return "project item names must be lowercase words joined by '-' and end in -dev|qa|prod"
    elif not NAME_RE.match(name):
        return "item names must be lowercase letters, digits and single '-' between words"
    return None


def match_item(name, patterns):
    """True if name equals a pattern or matches a '*-suffix' glob ('*' only as leading wildcard)."""
    for p in patterns:
        if p.startswith("*-"):
            if name.endswith(p[1:]) and len(name) > len(p) - 1:
                return True
        elif "*" not in p and name == p:
            return True
    return False


@dataclass
class ApiRoute:
    name: str
    org: str
    item: str
    upstream: str
    auth: str
    methods: list
    paths: list
    nodes: list
    auth_header: str = "Authorization"
    model: bool = False
    # When an approval the owner limited in time ends: machine -> seconds, "*" for every machine.
    until: dict = field(default_factory=dict)
    oauth: bool = False  # the key is a token from the owner's sign-in; the broker renews and sends it
    tools: object = None  # MCP tools the route may call: None (all), "read-only" or a list of names
    # Where the key goes when it is not one header: a query parameter, or the path ("/bot{}").
    query: str = ""
    prefix: str = ""
    also: dict = field(default_factory=dict)  # more headers, each with the item whose value it carries
    ca: str = ""  # a CA file for a service on your own network, in place of the system's authorities
    infisical_report: bool = False
    own_port: bool = False  # the service is not on port 443 (routes.toml only)
    github_repo: str = ""
    github_bundles: list = field(default_factory=list)

    @property
    def direct(self):
        """The read service adds the credential itself and connects straight to the service.
        fnox does the rest: it swaps one fixed value into one header, on port 443."""
        return bool(self.infisical_report or self.oauth or sigv4.scope(self.auth) or minted.scope(self.auth) or self.query
                    or self.prefix or self.also or self.ca or self.own_port)

    @property
    def own(self):
        """Header names this route sets, lower case. The caller's own are dropped."""
        return {self.auth_header.lower(), *(h.lower() for h in self.also)}

    def place(self, value, rest, query, headers):
        """(target, headers): the request with the key where the service wants it.
        ValueError for a stored value that cannot be part of an address."""
        base = urllib.parse.urlsplit(self.upstream).path.rstrip("/")
        if self.prefix:
            if not re.fullmatch(r"[A-Za-z0-9._~:@/-]+", value) or ".." in value or "//" in value:
                raise ValueError("not a path")
            base, rest = base + self.prefix.format(value), "" if rest == "/" else rest
        elif self.query:  # the caller's own parameter of that name is dropped
            kept = [p for p in query.split("&") if p and urllib.parse.unquote_plus(p.partition("=")[0]) != self.query]
            query = "&".join([*kept, self.query + "=" + urllib.parse.quote(value, safe="")])
        else:  # a token the broker fetched goes out as a Bearer token
            form = "Bearer {}" if minted.scope(self.auth) else self.auth
            headers = {**headers, self.auth_header: form.format(value)}
        return base + rest + ("?" + query if query else ""), headers

    def policy_fields(self):
        # Preserve existing workload bindings when upgrading unrelated routes.
        return {k: v for k, v in vars(self).items() if v or k not in ("github_repo", "github_bundles")}

    def workload_binding(self, node):
        payload = json.dumps([node, self.policy_fields()], sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()

    def allows(self, node, now):
        forever = float("inf")
        return node in self.nodes and min(self.until.get(node, forever), self.until.get("*", forever)) > now


@dataclass
class ValueRoute:
    name: str
    org: str
    item: str
    nodes: list
    claude_setup_token: bool = False


@dataclass
class ProjectRoute:
    name: str
    org: str
    nodes: list
    items: list


@dataclass
class Routes:
    api: dict = field(default_factory=dict)
    values: dict = field(default_factory=dict)
    projects: dict = field(default_factory=dict)
    agent_nodes: list = field(default_factory=list)
    trusted_value_nodes: list = field(default_factory=list)
    bellhop_nodes: list = field(default_factory=list)  # may ask the owner to allow a tool command
    vault_nodes: list = field(default_factory=list)  # may ask the owner to allow a Vaultwarden release

    def may_read_values(self, node):
        return node in self.trusted_value_nodes and node not in self.agent_nodes

    def allows_claude_setup_token(self, node, ref):
        route = self.values.get(ref)
        return (node in self.agent_nodes and ref == f"claude-code-oauth-{node}"
                and route is not None and route.claude_setup_token
                and route.org == "local" and route.item == ref and route.nodes == [node])

    def validate_owners(self, owners):
        if set(owners) & set(self.agent_nodes):
            raise RoutesError("agent_nodes must not also be owner_nodes")
        if set(owners) & set(self.bellhop_nodes):
            raise RoutesError("bellhop_nodes must not also be owner_nodes")
        if set(owners) & set(self.vault_nodes):
            raise RoutesError("vault_nodes must not also be owner_nodes")

    def for_org(self, org):
        def pick(d):
            return {k: v for k, v in d.items() if v.org == org}
        return Routes(pick(self.api), pick(self.values), pick(self.projects),
                      list(self.agent_nodes), list(self.trusted_value_nodes), list(self.bellhop_nodes),
                      list(self.vault_nodes))


@dataclass
class EntryConfig:
    owner_nodes: list
    tailnet_name: str


def _fail(kind, name, problem):
    raise RoutesError(f"[{kind}.{name}] {problem}")


def _common(kind, name, e):
    if not isinstance(e, dict):
        _fail(kind, name, "must be a table")
    if not ROUTE_NAME_RE.match(name):
        _fail(kind, name, "bad route name (lowercase letters, digits, '-', max 63 chars)")
    if name in RESERVED_ROUTES:
        _fail(kind, name, f"route name '{name}' is reserved")
    org = e.get("org")
    if org not in ORGS:
        _fail(kind, name, f"unknown org {org!r} (expected one of {', '.join(ORGS)})")
    nodes = e.get("nodes")
    if not isinstance(nodes, list) or not nodes or not all(isinstance(n, str) and n for n in nodes):
        _fail(kind, name, "nodes must be a non-empty list of machine names")
    return org, nodes


def _item(kind, name, e):
    item = e.get("item")
    if not isinstance(item, str):
        _fail(kind, name, "item is required")
    base = item[:-len("/notes")] if item.endswith("/notes") else item
    err = validate_item_name(base, None)
    if err:
        _fail(kind, name, f"bad item name {item!r}: {err}")
    return item


def _str_list(kind, name, e, key):
    v = e.get(key)
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
        _fail(kind, name, f"{key} must be a non-empty list of strings")
    return v


def canonical_api_path(path):
    """Fail closed on paths proxies/upstreams can interpret differently.

    Decode once for policy, reject encoded separators, nested escapes and dot segments.
    Ordinary percent-encoded UTF-8 and spaces remain usable in resource identifiers.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    if re.search(r"%(?![0-9a-fA-F]{2})|%(?:2f|5c|25)", path, re.I):
        return None
    try:
        decoded = urllib.parse.unquote(path, errors="strict")
    except UnicodeError:
        return None
    if (any(ord(c) < 32 or ord(c) == 127 for c in decoded)
            or any(c in decoded for c in "\\;?#%") or "//" in decoded
            or any(s in (".", "..") for s in decoded.split("/"))):
        return None
    return decoded


def api_path_allowed(path, paths):
    decoded = canonical_api_path(path)
    if decoded is None:
        return False
    # A prefix without a trailing slash allows the exact endpoint and its children,
    # never a sibling such as /emails-admin for /emails.
    return any(decoded == p or decoded.startswith(p if p.endswith("/") else p + "/")
               for p in paths)


def placement(header="Authorization", query="", prefix="", also=None):
    """Checks where a route puts its key: one header (the default), a query parameter or the
    path, and more headers that each carry another item. Returns `also`, checked."""
    also = {} if also is None else also
    names = [header, *also] if isinstance(also, dict) else [None]
    if (not all(isinstance(h, str) and HEADER_RE.match(h) and h.lower() not in NOT_KEY_HEADERS for h in names)
            or len({h.lower() for h in names}) != len(names) or len(also) > 4):
        raise RoutesError("header names take letters, digits and '-', each once, and none the broker sets itself")
    if not isinstance(query, str) or (query and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", query)):
        raise RoutesError("query must be the name of one query parameter")
    if not isinstance(prefix, str) or (prefix and (
            not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,128}\{\}", prefix) or ".." in prefix or "//" in prefix)):
        raise RoutesError('prefix must be a path that ends in {}, for example "/bot{}"')
    if sum(map(bool, (query, prefix, header.lower() != "authorization"))) > 1:
        raise RoutesError("the key goes in one place: give one of header, query and prefix")
    for item in also.values():
        base = item[:-len("/notes")] if isinstance(item, str) and item.endswith("/notes") else item
        if not isinstance(base, str) or validate_item_name(base, None):
            raise RoutesError("also: each header names the stored item it carries")
    return dict(also)


def proposed_api(spec, node):
    """Web grants can create a new API route for the authenticated agent only."""
    if not isinstance(spec, dict) or set(spec) - {"auth", "tools", "auth_header", "query", "also"} != {
            "name", "org", "item", "upstream", "methods", "paths"}:
        raise RoutesError("expected route name, org, item, upstream, methods and paths")
    # Bearer by default; Basic sends the item as stored, so it must already be base64("<key>:").
    # OAuth sends the token of the owner's sign-in as a Bearer token.
    # sigv4:<region>/<service>@<role ARN> is an AWS route: the broker signs each request as that
    # role (see sigv4.py).
    kind = spec.get("auth", "bearer")
    aws, mint = sigv4.scope(kind), minted.scope(kind)
    auth = kind if aws or mint else {"bearer": "Bearer {}", "basic": "Basic {}", "oauth": "Bearer {}"}.get(kind)
    if auth is None:
        raise RoutesError("auth must be bearer, basic, oauth, sigv4:<region>/<service>@<role ARN>, client-credentials:<token URL>, google:<scopes> or github-app:<app>/<installation>")
    if aws and aws[1] in sigv4.NOT_PROPOSED:
        raise RoutesError("that AWS service hands out credentials or stored secrets; only the owner can add such a route")
    if sigv4.key_problem(kind, spec["upstream"]):
        raise RoutesError(sigv4.key_problem(kind, spec["upstream"]))
    # A key in a header of its own, or in a query parameter, is sent as it is stored.
    header, query = spec.get("auth_header", "Authorization"), spec.get("query", "")
    also = placement(header, query, "", spec.get("also"))
    if "auth_header" in spec or query:
        if "auth" in spec:
            raise RoutesError("a key in a header of its own or in a query parameter takes no auth")
        auth = "{}"
    elif also and (aws or mint or kind == "oauth"):
        raise RoutesError("more keys go with a fixed key only")
    name, org, item, origin = (spec[k] for k in ("name", "org", "item", "upstream"))
    if mint and not (isinstance(origin, str) and minted.may_propose(kind, origin)):
        raise RoutesError("that kind of token goes to its own service only, and not to one that hands out "
                          "credentials; only the owner can add such a route")
    if not all(isinstance(x, str) for x in (name, org, item, origin, node)):
        raise RoutesError("invalid route fields")
    if not ROUTE_NAME_RE.fullmatch(name) or name in RESERVED_ROUTES or org not in ORGS:
        raise RoutesError("invalid or reserved route name or org")
    if not ROUTE_NAME_RE.fullmatch(node) or len(item) > 128 or validate_item_name(item, None):
        raise RoutesError("invalid agent or item name")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(origin) > 253 or not re.fullmatch(r"https://(?:" + label + r"\.)+[a-z]{2,63}", origin)
            or "xn--" in origin or origin.endswith((".localhost", ".local", ".internal", ".ts.net"))):
        raise RoutesError("use the provider's canonical public HTTPS origin")
    methods, paths = spec["methods"], spec["paths"]
    if not isinstance(methods, list) or not 1 <= len(methods) <= 7 or any(
            m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS") for m in methods):
        raise RoutesError("invalid HTTP methods")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 16 or any(
            not isinstance(p, str) or not re.fullmatch(r"/[a-zA-Z0-9_~./:-]{1,255}", p)  # ":" for /models/NAME:action
            or canonical_api_path(p) != p for p in paths):
        raise RoutesError("use explicit canonical path prefixes")
    return ApiRoute(name, org, minted.item_ref(auth, item), origin, auth, sorted(set(methods)), sorted(set(paths)),
                    [node], tools=tool_limit(spec.get("tools")), oauth=spec.get("auth") == "oauth",
                    auth_header=header, query=query, also=also)


# What decides where a route's key goes. A machine that joins a route keeps it only while these
# stay as they were when the owner approved the join.
BINDING = ("org", "item", "upstream", "auth", "auth_header")
# The same, for what only some routes have. Left out of a binding when empty, so the approvals
# of ordinary routes stay as they were written.
MORE_BINDING = ("query", "prefix", "also", "ca", "infisical_report", "github_repo", "github_bundles")


def join_binding(route):
    return {**{k: getattr(route, k) for k in BINDING},
            **{k: getattr(route, k) for k in MORE_BINDING if getattr(route, k)}}


def spec_binding(spec):
    """The binding a join request was shown and approved with."""
    return {k: spec[k] for k in (*BINDING, *MORE_BINDING) if k in spec}


def new_kind(spec):
    """True for a proposed route that versions before 0.7 cannot load (see GRANT_SUFFIXES)."""
    auth = spec.get("auth")
    return (any(k in spec for k in ("auth_header", "query", "also")) or bool(minted.scope(auth))
            or bool(sigv4.scope(auth) and not sigv4.role(auth)))


# Fixed upstream origins and protocols for API-billed model traffic.
MODEL_ORIGINS = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "openrouter": "https://openrouter.ai/api",
}


def model_route(name, entry):
    org, nodes = _common("model", name, entry)
    if set(entry) != {"org", "item", "nodes", "provider", "client"}:
        _fail("model", name, "expected org, item, nodes, provider and client")
    provider, client = entry["provider"], entry["client"]
    if client == "claude" and provider in ("anthropic", "openrouter"):
        paths = ["/v1/messages", "/v1/messages/count_tokens"]
    elif client == "codex" and provider in ("openai", "openrouter"):
        paths = ["/v1/responses"]
        if provider == "openai":
            paths.append("/v1/responses/compact")
    else:
        _fail("model", name, "unsupported client/provider pair")
    item = _item("model", name, entry)
    if item.startswith("claude-code-oauth-") or "/" in item:
        _fail("model", name, "use a dedicated provider API key item")
    header, auth = ("x-api-key", "{}") if provider == "anthropic" else ("Authorization", "Bearer {}")
    return ApiRoute(name, org, item, MODEL_ORIGINS[provider], auth, ["POST"], paths, nodes,
                    auth_header=header, model=True)


# How a web approval is kept. Each later suffix holds what an earlier version cannot load, and
# that version never reads it: after a rollback such an approval is gone, never permanent or
# wider, and never a file that stops every route from loading.
#   .json    a plain route or join
#   .grant   one with an end ("until"), a tool list or an OAuth sign-in
#   .grant2  an AWS route
#   .grant3  a key in a header of its own or in a query parameter, more than one key, or a
#            token the broker fetches
GRANT_SUFFIXES = (".json", ".grant", ".grant2", ".grant3")


def _grant(file, keys, now):
    """A grant file's content, or None for an approval whose time has run out."""
    grant = json.loads(file.read_bytes())
    extra = set() if file.suffix == ".json" else {"until"}
    if not isinstance(grant, dict) or not keys <= set(grant) <= keys | extra:
        raise RoutesError("invalid web-approved grant")
    until = grant.get("until")
    if until is not None and type(until) is not int:
        raise RoutesError("invalid web-approved grant")
    return None if until is not None and until <= now else grant


def load_routes(path, now=None):
    now = time.time() if now is None else now
    with open(path, "rb") as f:
        conf = tomllib.load(f)
    routes = Routes()
    security = conf.get("security", {})
    kinds = ("agent_nodes", "trusted_value_nodes", "bellhop_nodes", "vault_nodes")
    if not isinstance(security, dict) or set(security) - set(kinds):
        raise RoutesError("security: expected agent_nodes, trusted_value_nodes, bellhop_nodes and vault_nodes only")
    for key in kinds:
        nodes = security.get(key, [])
        if not isinstance(nodes, list) or not all(
                isinstance(n, str) and ROUTE_NAME_RE.fullmatch(n) for n in nodes):
            raise RoutesError(f"security: {key} must be a list of lowercase machine names")
        setattr(routes, key, list(nodes))
    if set(routes.agent_nodes) & set(routes.trusted_value_nodes):
        raise RoutesError("agent_nodes must not also be trusted_value_nodes")
    if set(routes.bellhop_nodes) & (set(routes.agent_nodes) | set(routes.trusted_value_nodes)):
        raise RoutesError("bellhop_nodes must not also be agent_nodes or trusted_value_nodes")
    if set(routes.vault_nodes) & (set(routes.agent_nodes) | set(routes.trusted_value_nodes) | set(routes.bellhop_nodes)):
        raise RoutesError("vault_nodes must not also be agent_nodes, trusted_value_nodes or bellhop_nodes")
    for name, e in conf.get("api", {}).items():
        org, nodes = _common("api", name, e)
        upstream = e.get("upstream")
        try:
            up = urllib.parse.urlsplit(upstream) if isinstance(upstream, str) else None
            valid = (up and up.scheme == "https" and up.hostname and up.port != 0
                     and up.username is None and up.path in ("", "/")
                     and not up.query and not up.fragment
                     and not any(c.isspace() or ord(c) < 32 for c in upstream))
        except ValueError:
            valid = False
        if not valid:
            _fail("api", name, "upstream must be an https:// origin, without userinfo, path or query")
        header, query, prefix = e.get("header", "Authorization"), e.get("query", ""), e.get("prefix", "")
        try:
            also = placement(header, query, prefix, e.get("also"))
        except RoutesError as exc:
            _fail("api", name, str(exc))
        auth = e.get("auth", "{}" if query or prefix else None)
        fetched = sigv4.scope(auth) or minted.scope(auth)
        if not fetched and (not isinstance(auth, str) or auth.count("{}") != 1
                            or any(c in auth.replace("{}", "") for c in "{}\r\n")):
            _fail("api", name, "auth must be a string containing {}, sigv4:<region>/<service>@<role ARN>, "
                  "client-credentials:<token URL>, google:<scopes> or github-app:<app>/<installation>")
        if sigv4.key_problem(auth, upstream):
            _fail("api", name, sigv4.key_problem(auth, upstream))
        if (query or prefix) and auth != "{}":
            _fail("api", name, "auth has no meaning with query or prefix: the key is sent as it is stored")
        if (fetched or e.get("oauth")) and (also or query or prefix or header != "Authorization"):
            _fail("api", name, "header, query, prefix and also go with a fixed key only")
        if minted.scope(auth) and e.get("oauth"):
            _fail("api", name, "oauth is the owner's sign-in; it does not go with a token the broker fetches")
        ca = e.get("ca", "")
        if not isinstance(ca, str) or (ca and not (os.path.isabs(ca) and os.path.isfile(ca))):
            _fail("api", name, "ca must be the full path of a certificate file that exists")
        paths = _str_list("api", name, e, "paths")
        if any(canonical_api_path(p) != p or "%" in p or "*" in p for p in paths):
            _fail("api", name, "paths must be canonical absolute paths without escapes or wildcards")
        methods = _str_list("api", name, e, "methods")
        if any(m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS") for m in methods):
            _fail("api", name, "unsupported HTTP method")
        try:
            tools = tool_limit(e.get("tools"))
        except RoutesError as exc:
            _fail("api", name, str(exc))
        if not isinstance(e.get("oauth", False), bool):
            _fail("api", name, "oauth must be true or false")
        repo, bundles = "", []
        if "github_repo" in e or "github_bundles" in e:
            repo = e.get("github_repo")
            bundles = _str_list("api", name, e, "github_bundles")
            if "github-rerun" in bundles and "github-ci" not in bundles:
                _fail("api", name, "github-rerun requires github-ci")
            if (not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}", repo)
                    or not set(bundles) <= github.BUNDLES or org != "local"
                    or not set(nodes) <= set(routes.agent_nodes) or not minted.GITHUB_RE.fullmatch(auth)
                    or upstream != "https://api.github.com" or ca or tools is not None
                    or methods != ["POST"] or paths != ["/github"]):
                _fail("api", name, "invalid GitHub App repository, permissions or endpoint")
        report = e.get("infisical_report", False)
        if not isinstance(report, bool) or (report and (
                methods != ["GET"] or len(paths) != 1 or header != "Authorization"
                or query or prefix or also or tools is not None or e.get("oauth")
                or not (auth == "Bearer {}" or (minted.scope(auth) and auth.startswith("client-credentials:"))))):
            _fail("api", name, "infisical_report requires one GET path and bearer or client credentials")
        routes.api[name] = ApiRoute(name, org, minted.item_ref(auth, _item("api", name, e)), upstream, auth,
                                    methods, paths, nodes, tools=tools, oauth=e.get("oauth", False),
                                    auth_header=header, query=query, prefix=prefix, also=also, ca=ca,
                                    own_port=up.port not in (None, 443), infisical_report=report,
                                    github_repo=repo, github_bundles=bundles)
    models = conf.get("model", {})
    if not isinstance(models, dict):
        raise RoutesError("model: expected named route tables")
    for name, entry in models.items():
        if name in routes.api or name in conf.get("project", {}):
            _fail("model", name, "name conflicts with another route")
        routes.api[name] = model_route(name, entry)
    for name, e in conf.get("value", {}).items():
        org, nodes = _common("value", name, e)
        opt_in = e.get("claude_setup_token", False)
        if not isinstance(opt_in, bool):
            _fail("value", name, "claude_setup_token must be a boolean")
        routes.values[name] = ValueRoute(name, org, _item("value", name, e), nodes, opt_in)
        if opt_in and not routes.allows_claude_setup_token(nodes[0], name):
            _fail("value", name, "claude_setup_token requires one agent node and its exact "
                  "local/claude-code-oauth-<node> route and item")
    for name, e in conf.get("project", {}).items():
        org, nodes = _common("project", name, e)
        items = _str_list("project", name, e, "items")
        for pat in items:
            if not PATTERN_RE.match(pat):
                _fail("project", name, f"bad items entry {pat!r}")
        routes.projects[name] = ProjectRoute(name, org, nodes, items)
    for r in (*routes.values.values(), *routes.projects.values()):
        if isinstance(r, ValueRoute) and r.claude_setup_token:
            continue  # Exact local route and single agent were validated above.
        if set(r.nodes) & set(routes.agent_nodes):
            raise RoutesError(f"route {r.name}: agent_nodes cannot be granted raw-value routes")
    grants = Path(path).parent / "approved-routes.d"
    files = sorted(f for suffix in GRANT_SUFFIXES for f in grants.glob("*" + suffix))
    for file in (f for f in files if "+" not in f.stem):  # new routes: <route>.json
        grant = _grant(file, {"spec", "node", "request"}, now)
        if grant is None:
            continue
        route = proposed_api(grant["spec"], grant["node"])
        if file.stem != route.name or route.name in routes.api:
            raise RoutesError("web-approved route name conflicts with another route")
        if "until" in grant:  # the route itself is temporary, also for machines that join it
            route.until["*"] = grant["until"]
        if grant["node"] in routes.agent_nodes:
            routes.api[route.name] = route
    for file in (f for f in files if "+" in f.stem):  # joins: <route>+<machine>.json
        grant = _grant(file, {"join", "node", "request", "bind"}, now)
        if grant is None:
            continue
        if (not all(isinstance(grant[k], str) and ROUTE_NAME_RE.fullmatch(grant[k]) for k in ("join", "node"))
                or file.stem != f"{grant['join']}+{grant['node']}"):
            raise RoutesError("invalid web-approved join")
        route = routes.api.get(grant["join"])
        # A join follows the route only while its key, address and auth stay as approved.
        if (route and not route.model and not route.github_repo and grant["node"] in routes.agent_nodes
                and grant["node"] not in route.nodes and join_binding(route) == grant["bind"]):
            route.nodes = [*route.nodes, grant["node"]]
            if "until" in grant:
                route.until[grant["node"]] = grant["until"]
    return routes


def load_entry_config(path):
    with open(path, "rb") as f:
        conf = tomllib.load(f)
    owners = conf.get("owner_nodes")
    tailnet = conf.get("tailnet_name")
    if not isinstance(owners, list) or not owners or not all(isinstance(n, str) for n in owners):
        raise RoutesError("entry config: owner_nodes must be a non-empty list")
    if not isinstance(tailnet, str) or not tailnet:
        raise RoutesError("entry config: tailnet_name is required")
    return EntryConfig(list(owners), tailnet)
