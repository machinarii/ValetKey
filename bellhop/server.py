#!/usr/bin/python3 -I
"""bellhop: runs listed tools and forwards listed MCP servers for other machines.

Runs on a machine that holds logins and has no agent. A caller (an agent machine) may:

  PUT  /file?ext=png     upload one file, get an id back
  POST /run/<tool>       run a listed tool with checked arguments in an empty folder
  GET  /file/<id>        fetch a file the tool wrote (deleted once fetched)
  ANY  /mcp/<name>/...   reach a listed MCP server; the bellhop adds its key
  GET  /tools            what this caller may use
  POST /request          ask the owner to install a tool or MCP server here (names only); answers with
                         how a known tool fits (known-tools.toml) and, for an npm tool, an approval link
  POST /propose          ask the owner to allow one more command of a listed tool, on the broker's page

Owner, on the bellhop:  valetkey-bellhop --requests   and   valetkey-bellhop --done ID

Web approvals (optional, bellhop.broker): the owner approves a proposed command on the broker's
approval page with an authenticator code. This bellhop fetches its approved commands from the
broker; the broker cannot reach the bellhop or run anything on it. bellhop.toml stays the floor:
an approval only adds a command for one caller, and the rules below still apply to it.
Tool updates are approved the same way and installed by updates.py, not by this service.

Callers are named by Tailscale machine name. Listens on plain HTTP: put ValetKey's broker_front
in front of it for TLS (it reports the real peer in X-Broker-Peer, trusted from loopback only).
"""
import argparse
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(HERE, "..", "broker")):  # installed next to brokerlib/, or in the checkout
    if os.path.isdir(os.path.join(_p, "brokerlib")):
        sys.path.insert(0, _p)
        break
from brokerlib.httpbase import BrokerHandler, BrokerServer  # noqa: E402
from brokerlib.identity import Whois, peer_ip  # noqa: E402

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
FILE_ID = re.compile(r"[a-f0-9]{32}(\.[a-z0-9]{1,8})?")
# An argument that points outside the job folder: /x, ~x, -o/x, key=/x, @/x, file:/x, or a .. step.
PATHY = re.compile(r"(^|[=@:,])[/~]|^-[A-Za-z0-9][/~]|(^|/)\.\.(/|$)")
MAX_ARGS, MAX_ARG, MAX_OUTPUT, MAX_PENDING, KEEP_SECONDS = 64, 4096, 1 << 20, 20, 3600
MAX_MCP_BODY = 10 * 1024 * 1024
MAX_MEMBERS = 10000  # files and folders in one folder sent along
MAX_REQUESTS = 100
REQUESTS_LOCK = threading.Lock()
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
DROP_IN = HOP | {"authorization", "cookie", "x-broker-peer", "x-broker-loopback"}
DROP_OUT = HOP | {"server", "date", "set-cookie"}
NOT_LISTED = "that command is not on the list"
UPDATE_SOURCE = re.compile(r"npm:(@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{0,60}")
WORD = re.compile(r"[a-z0-9][a-z0-9:._-]{0,39}")  # a subcommand word: no option, no path, no value
# Words that touch a tool's login. A web approval can never allow a command that has one of them;
# only bellhop.toml, edited at this machine's console, can. Each tool may add its own (never = [...]).
NEVER = {"login", "logout", "auth", "env", "token", "tokens", "config", "configure", "secret", "secrets",
         "credentials"}


def load(path):
    """Parsed and checked configuration. Anything unclear is an error: the bellhop must not start."""
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    bellhop = raw.get("bellhop", {})
    cfg = {"identity": bellhop.get("identity", "tailscale"), "addresses": raw.get("address", {}),
           "listen": bellhop.get("listen", "127.0.0.1:8460"), "spool": bellhop.get("spool", "/var/lib/bellhop"),
           "max_upload": int(bellhop.get("max_upload_mb", 50)) * 1024 * 1024, "tools": {}, "mcp": {},
           "broker": None, "update_wait_days": bellhop.get("update_wait_days", 3)}
    if type(cfg["update_wait_days"]) is not int or cfg["update_wait_days"] < 0:
        raise ValueError("bellhop.update_wait_days must be a whole number of days")
    if cfg["identity"] not in ("tailscale", "address"):
        raise ValueError("bellhop.identity must be 'tailscale' or 'address'")
    if "broker" in bellhop:  # web approvals of new commands; without it, only this file allows anything
        b = urllib.parse.urlsplit(bellhop["broker"])
        if not b.hostname or b.username or b.query or b.fragment or b.path not in ("", "/") or not (
                b.scheme == "https" or (b.scheme == "http" and b.hostname in ("127.0.0.1", "localhost", "::1"))):
            raise ValueError("bellhop.broker must be the broker's https address, without a path")
        cfg["broker"] = b

    def callers(kind, name, entry):
        who = entry.get("callers")
        if not (NAME.fullmatch(name) and isinstance(who, list) and who
                and all(isinstance(w, str) and NAME.fullmatch(w) for w in who)):
            raise ValueError(f"{kind}.{name}: needs a lowercase name and a non-empty callers list")
        return who

    if not all(NAME.fullmatch(str(n)) for n in cfg["addresses"].values()):
        raise ValueError("address: names must be lowercase machine names")
    for name, t in raw.get("tool", {}).items():
        allow = t.get("allow")
        if not (isinstance(allow, list) and allow and all(isinstance(a, str) and a.split() for a in allow)):
            raise ValueError(f"tool.{name}: allow must list the subcommands callers may run")
        if not os.path.isabs(t.get("command", "")):
            raise ValueError(f"tool.{name}: command must be an absolute path")
        never = t.get("never", [])
        if not (isinstance(never, list) and all(isinstance(w, str) for w in never)):
            raise ValueError(f"tool.{name}: never must list words")
        update = t.get("update")  # where updates.py looks for releases; only this file can name it
        if update is not None and not (isinstance(update, str) and UPDATE_SOURCE.fullmatch(update)):
            raise ValueError(f'tool.{name}: update must be "npm:PACKAGE"')
        cfg["tools"][name] = {"command": t["command"], "allow": [a.split() for a in allow],
                              "deny": set(t.get("deny", [])), "timeout": int(t.get("timeout", 300)),
                              "never": NEVER | set(never), "update": update, "callers": callers("tool", name, t)}
    for name, m in raw.get("mcp", {}).items():
        u = urllib.parse.urlsplit(m.get("upstream", ""))
        local = u.hostname in ("127.0.0.1", "localhost", "::1")
        if not u.hostname or u.username or u.query or u.fragment or not (
                u.scheme == "https" or (u.scheme == "http" and local)):
            raise ValueError(f"mcp.{name}: upstream must be https (http only for this machine)")
        if bool(m.get("header")) != bool(m.get("value_file")):
            raise ValueError(f"mcp.{name}: give header and value_file together, or neither")
        cfg["mcp"][name] = {"url": u, "header": m.get("header"), "value_file": m.get("value_file"),
                            "callers": callers("mcp", name, m)}
    # Who may file an install request: anyone already named above, unless bellhop.requesters says otherwise.
    named = {w for kind in ("tools", "mcp") for e in cfg[kind].values() for w in e["callers"]}
    cfg["requesters"] = set(bellhop.get("requesters", named | set(cfg["addresses"].values())))
    return cfg


KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-tools.toml")
FITS = ("local", "broker", "bellhop", "project", "no")


def known(kind, name, source=""):
    """What known-tools.toml says about a popular tool, or None: how it fits, why, and what to do."""
    try:
        with open(KNOWN, "rb") as f:
            tools = tomllib.load(f).get(kind, {})
    except (OSError, tomllib.TOMLDecodeError):
        return None
    key = name.lower()
    for tname, t in tools.items():
        if key == tname or key in t.get("aliases", []) or (source and source == t.get("source")):
            if t.get("fits") in FITS:
                return {"name": tname, "fits": t["fits"], "why": t.get("why", ""), "how": t.get("how", ""),
                        "source": t.get("source", "")}
    return None


def waiting(cfg):
    """Install requests the owner has not handled yet."""
    try:
        with open(os.path.join(cfg["spool"], "requests.jsonl")) as f:
            return [json.loads(line) for line in f if line.strip()]
    except FileNotFoundError:
        return []


def proposable(tool, words):
    """Reason these first words of a command can never be approved on the web, or None."""
    if not (isinstance(words, list) and 1 <= len(words) <= 4
            and all(isinstance(w, str) and WORD.fullmatch(w) for w in words)):
        return "name the command by its first 1 to 4 plain words, without options"
    if any(w in tool["never"] or w in tool["deny"] for w in words):
        return "that command can only be allowed at the bellhop's console"
    return None


def broker_call(cfg, method, path, body=None):
    """(status, reply bytes) from the broker's entry service. This bellhop calls; the broker never does."""
    b = cfg["broker"]
    if b.scheme == "https":
        conn = http.client.HTTPSConnection(b.hostname, b.port or 443, timeout=15, context=ssl.create_default_context())
    else:  # tests only: load() takes http for this machine alone
        conn = http.client.HTTPConnection(b.hostname, b.port or 80, timeout=15)
    try:
        conn.request(method, "/entry" + path, json.dumps(body).encode() if body is not None else None,
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read(1 << 16)
    finally:
        conn.close()


UNITS = ("bellhop", "valetkey-broker-front", "valetkey-broker-cert.timer", "bellhop-update.timer")


def own_address(name):
    """(days the certificate still has, status of one call) for this bellhop under its tailnet name."""
    conn = http.client.HTTPSConnection(name, timeout=10, context=ssl.create_default_context())
    try:
        conn.connect()
        left = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"]) - time.time()
        conn.request("GET", "/bellhop/tools")
        return int(left // 86400), conn.getresponse().status
    finally:
        conn.close()


def check(cfg, run=subprocess.run, call=own_address, reach=broker_call):
    """`sudo valetkey-bellhop check`, at the console: the units, the tailnet name and its certificate,
    one call to itself, what the settings list and whether the broker answers. Names and states only,
    never a key or a login. True if nothing failed."""
    bad = []

    def row(name, state, ok=True):
        print(f"{name:<28} {state if ok else 'FAIL  ' + state}")
        ok or bad.append(name)

    print("== units")
    for unit in UNITS:
        state = run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip() or "unknown"
        row(unit, state, state == "active")
    print("== address")
    try:
        me = json.loads(run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=15).stdout)["Self"]
        name = me["DNSName"].rstrip(".")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        me, name = {}, ""
    row("tailnet name", name or "none (is Tailscale up?)", bool(name))
    row("tailnet tags", ", ".join(me.get("Tags") or []) or "none")
    if name:
        try:
            days, status = call(name)
            # 14 days: the weekly renewal has failed more than once by then.
            row("certificate", f"{days} days left", days >= 14)
            row("https call to itself", str(status), status == 200)
        except (OSError, http.client.HTTPException) as err:  # a certificate for another name lands here
            row("https call to itself", f"{type(err).__name__}: {err}"[:200], False)
    print("== code and settings")
    try:
        with open(os.path.join(HERE, "COMMIT")) as f:
            commit = f.read().strip()[:12]
    except OSError:
        commit = ""
    row("installed commit", commit or "unknown (installed by hand, not by update)")
    row("tools", ", ".join(sorted(cfg["tools"])) or "none")
    row("mcp servers", ", ".join(sorted(cfg["mcp"])) or "none")
    row("install requests waiting", str(len(waiting(cfg))))
    if cfg["broker"]:
        try:
            row("broker", f"{cfg['broker'].hostname} answers ({reach(cfg, 'GET', '/')[0]})")
        except (OSError, http.client.HTTPException) as err:  # a renamed broker lands here
            row("broker", f"{cfg['broker'].hostname}: {type(err).__name__}: {err}"[:200], False)
    else:
        row("broker", "not set (commands are allowed only in bellhop.toml)")
    return not bad


class Approved:
    """Commands the owner approved on the broker's page. Asked for only when a call is not on the
    list in bellhop.toml, and kept for a minute. If the broker cannot be asked there are none."""
    def __init__(self, cfg, clock=time.monotonic):
        self.cfg, self.clock, self.lock, self.grants, self.next = cfg, clock, threading.Lock(), [], None

    def commands(self, name, who, tool):
        with self.lock:
            if self.next is None or self.clock() >= self.next:
                try:
                    status, raw = broker_call(self.cfg, "GET", "/v1/bellhop-grants")
                    self.grants, wait = (json.loads(raw)["grants"] if status == 200 else []), 60
                except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
                    self.grants, wait = [], 10
                self.next = self.clock() + wait
            grants = self.grants if isinstance(self.grants, list) else []
        now = time.time()
        # Each one is checked again here, against today's rules: the broker's answer adds, it never overrides.
        return [{"words": g["words"], "project": g.get("project") is True}
                for g in grants if isinstance(g, dict) and g.get("tool") == name and g.get("asker") == who
                and isinstance(g.get("until"), int) and (g["until"] == 0 or g["until"] > now)
                and proposable(tool, g.get("words")) is None]


def check_args(tool, args, files, approved=()):
    """Reason the call is refused, or None. The allow list is the control; the rest is a second layer.
    `approved` are commands the owner allowed on the web for this caller: additions to the list."""
    if not (isinstance(args, list) and len(args) <= MAX_ARGS and all(
            isinstance(a, str) and len(a) <= MAX_ARG and "\0" not in a for a in args)):
        return "bad arguments"
    if not (isinstance(files, list) and len(files) <= MAX_PENDING and all(
            isinstance(f, str) and FILE_ID.fullmatch(f) for f in files)):
        return "bad file list"
    listed = any(args[:len(seq)] == seq for seq in tool["allow"])
    if not listed and not any(args[:len(seq)] == seq for seq in approved):
        return NOT_LISTED
    for a in args:
        if a in tool["deny"] or a.split("=", 1)[0] in tool["deny"]:
            return "that option is not allowed"
        if not listed and a in tool["never"]:  # a web approval never reaches the login, wherever the word stands
            return "that word is only allowed by the bellhop's own list"
        if PATHY.search(re.sub(r"https?://[^\s,]*", "", a)):
            return "paths outside the job folder are not allowed"
    return None


def unpack(path, limit):
    """Replace an uploaded tar file with the folder it holds. Plain files and folders only: no
    links, no devices, no holes, nothing outside the folder, and no more bytes than an upload may
    have. Nothing in it is run."""
    with tarfile.open(path, "r:") as tar:  # "r:" takes no compression: what was uploaded is the size
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS or sum(m.size for m in members) > limit or not all(
                m.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) and not m.sparse
                and not m.name.startswith("/") for m in members):
            raise tarfile.TarError("not a plain folder")
        os.mkdir(path + ".d")
        tar.extractall(path + ".d", members, filter="data")  # refuses a .. step out of the folder
    os.unlink(path)
    os.rename(path + ".d", path)


def sweep(folder):
    """Drop uploads and results nobody collected."""
    cutoff = time.time() - KEEP_SECONDS
    for entry in os.scandir(folder):
        if entry.stat(follow_symlinks=False).st_mtime < cutoff:
            shutil.rmtree(entry.path) if entry.is_dir(follow_symlinks=False) else os.unlink(entry.path)


class Handler(BrokerHandler):
    server_version = "bellhop"

    def handle_guarded(self):
        cfg = self.server.ctx["cfg"]
        if cfg["identity"] == "address":  # test networks: direct peers only, no forwarded header
            who = cfg["addresses"].get(self.client_address[0], "")
        else:
            who = self.server.ctx["whois"].machine(peer_ip(self))
        self.who = who if NAME.fullmatch(who or "") else ""
        self.guarded(self.dispatch, self.who, "-")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_guarded

    def reply(self, route, status, text):
        self.send_text(status, text)
        self.audit(self.who, route, status)

    def box(self, kind):
        path = os.path.join(self.server.ctx["cfg"]["spool"], self.who, kind)
        os.makedirs(path, mode=0o700, exist_ok=True)
        sweep(path)
        return path

    def dispatch(self):
        cfg, method = self.server.ctx["cfg"], self.command
        if not self.who:
            return self.reply("-", 403, "unknown caller")
        if "#" in self.path or not self.path.startswith("/"):
            return self.reply("-", 400, "bad request target")
        parts = urllib.parse.urlsplit(self.path)
        seg = parts.path.split("/")[1:]
        if seg[0] == "tools" and method == "GET" and len(seg) == 1:
            mine = {k: sorted(n for n, e in cfg[k].items() if self.who in e["callers"]) for k in ("tools", "mcp")}
            self.send_json(200, mine)
            return self.audit(self.who, "tools", 200)
        if seg[0] == "file" and method == "PUT" and len(seg) == 1:
            return self.upload(urllib.parse.parse_qs(parts.query))
        if seg[0] == "file" and method == "GET" and len(seg) == 2:
            return self.fetch(seg[1])
        if seg[0] == "run" and method == "POST" and len(seg) == 2:
            return self.run(seg[1])
        if seg[0] == "request" and method == "POST" and len(seg) == 1:
            return self.install_request()
        if seg[0] == "propose" and method == "POST" and len(seg) == 1:
            return self.propose()
        if seg[0] == "mcp" and len(seg) >= 2:
            return self.mcp(seg[1], parts.path[len("/mcp/" + seg[1]):], parts.query)
        self.reply("-", 404, "not found")

    def install_request(self):
        """Note that a caller wants a tool or MCP server installed here. The owner decides; nothing runs."""
        cfg = self.server.ctx["cfg"]
        if self.who not in cfg["requesters"]:
            return self.reply("request", 403, "not allowed")
        try:
            ask = json.loads(self.read_body(8192) or b"")
            entry = {k: ask.get(k, "") for k in ("kind", "name", "source", "note")}
        except (ValueError, AttributeError):
            return self.reply("request", 400, "body must be JSON")
        if not (entry["kind"] in ("mcp", "cli") and all(isinstance(v, str) for v in entry.values())
                and re.fullmatch(r"[A-Za-z0-9@][A-Za-z0-9@/._-]{0,99}", entry["name"])
                and len(entry["source"]) <= 300 and len(entry["note"]) <= 500):
            return self.reply("request", 400, "needs kind mcp or cli, a plain name, and a short source and note")
        for k in ("source", "note"):  # the owner reads these in a terminal: no control characters
            entry[k] = re.sub(r"[^\x20-\x7e]", "?", entry[k])
        entry.update(id=secrets.token_hex(4), who=self.who, at=time.strftime("%Y-%m-%d %H:%M"))
        info = known(entry["kind"], entry["name"], entry["source"])
        if info:
            entry["fits"] = info["fits"]
        with REQUESTS_LOCK:
            if len(waiting(cfg)) >= MAX_REQUESTS:
                return self.reply("request", 429, "too many requests waiting")
            with open(os.path.join(cfg["spool"], "requests.jsonl"), "a") as f:
                f.write(json.dumps(entry) + "\n")
        answer = {"id": entry["id"], **({k: info[k] for k in ("fits", "why", "how")} if info else {})}
        # An npm tool can be approved on the broker's page: then the bellhop installs it within the hour.
        # A known tool installs from its known package only, so a look-alike name cannot slip in.
        source = info["source"] if info else entry["source"]
        name = (info["name"] if info else entry["name"].lower()).rpartition("/")[2]
        if entry["kind"] == "cli" and cfg["broker"] and UPDATE_SOURCE.fullmatch(source) and NAME.fullmatch(name):
            why = re.sub(r"[^\x20-\x7e]", "?", entry["note"])[:200].strip() or "asked by an agent"
            try:
                status, raw = broker_call(cfg, "POST", "/v1/route-requests", {
                    "bellhop": "install", "tool": name, "source": source, "asker": self.who, "why": why,
                    **({"fits": info["fits"]} if info else {})})
                rid = json.loads(raw)["id"] if status == 201 else None
            except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
                rid = None
            if isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{40}", rid):
                answer["approve"] = f"{cfg['broker'].geturl().rstrip('/')}/entry/approve/{rid}"
        self.send_json(200, answer)
        self.audit(self.who, "request", 200, f"{entry['kind']} id={entry['id']}"
                   + (f" fits={info['fits']}" if info else "") + (" approval filed" if "approve" in answer else ""))

    def propose(self):
        """Ask the owner, on the broker's approval page, to allow one more command of a listed tool for
        this caller. Checked here first, so the page never offers what this bellhop would not run."""
        cfg = self.server.ctx["cfg"]
        try:
            ask = json.loads(self.read_body(8192) or b"")
            name, words, why, project = ask["tool"], ask["words"], ask["why"], ask.get("project", False)
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply("propose", 400, "body must be JSON with tool, words and why")
        if not isinstance(project, bool):
            return self.reply("propose", 400, "project must be true or false")
        tool = cfg["tools"].get(name) if isinstance(name, str) else None
        if not tool or self.who not in tool["callers"]:
            return self.reply("propose", 403, "not allowed")
        if not cfg["broker"]:
            return self.reply("propose", 501, "web approvals are not set up on this bellhop; the owner adds "
                              "commands in bellhop.toml at its console")
        refused = proposable(tool, words)
        if refused:
            return self.reply("propose", 403, refused)
        if any(words[:len(seq)] == seq for seq in tool["allow"]):
            return self.reply("propose", 409, "that command is already on the list")
        if not (isinstance(why, str) and 0 < len(why) <= 200 and why.isascii() and why.isprintable()):
            return self.reply("propose", 400, "give a short reason in plain characters")
        try:
            status, raw = broker_call(cfg, "POST", "/v1/route-requests", {
                "bellhop": "command", "tool": name, "words": words, "asker": self.who, "why": why,
                **({"project": True} if project else {})})
            rid = json.loads(raw)["id"] if status == 201 else None
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            return self.reply("propose", 502, "the broker could not be reached")
        if not (isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{40}", rid)):
            said = re.sub(r"[^\x20-\x7e]", "?", raw.decode(errors="replace"))[:200]
            return self.reply("propose", 502, f"the broker did not take the request ({status}): {said}")
        self.send_json(200, {"id": rid, "approve": f"{cfg['broker'].geturl().rstrip('/')}/entry/approve/{rid}"})
        self.audit(self.who, "propose", 200, f"{name} id={rid[:8]}" + (" with the project folder" if project else ""))

    def upload(self, query):
        ext = query.get("ext", [""])[0]
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[a-z0-9]{0,8}", ext) or not length.isdigit():
            return self.reply("file", 400, "needs a length and a short lowercase extension")
        if int(length) > self.server.ctx["cfg"]["max_upload"]:
            self.close_connection = True
            return self.reply("file", 413, "file too large")
        box = self.box("in")
        if len(os.listdir(box)) >= MAX_PENDING:
            return self.reply("file", 429, "too many files waiting")
        fid = secrets.token_hex(16) + ("." + ext if ext else "")  # our name, never the caller's
        left, path = int(length), os.path.join(box, fid)
        with open(path, "xb") as out:
            while left:
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    break
                out.write(chunk)
                left -= len(chunk)
        self._body_read = True
        if left:
            os.unlink(path)
            self.close_connection = True
            return self.reply("file", 400, "upload cut short")
        self.reply("file", 200, fid)

    def fetch(self, fid):
        path = os.path.join(self.box("out"), fid)
        if not re.fullmatch(r"[a-f0-9]{32}", fid) or not os.path.isfile(path):
            return self.reply("file", 404, "not found")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(os.path.getsize(path)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        with open(path, "rb") as f:
            shutil.copyfileobj(f, self.wfile)
        os.unlink(path)
        self.audit(self.who, "file", 200)

    def run(self, name):
        tool = self.server.ctx["cfg"]["tools"].get(name)
        route = "run:" + name if tool else "run"
        if not tool or self.who not in tool["callers"]:
            return self.reply(route, 403, "not allowed")
        try:
            call = json.loads(self.read_body(1 << 20) or b"")
            args, files, folders = call["args"], call.get("files", []), call.get("folders", [])
            sent_project = call.get("project")
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.reply(route, 400, "body must be JSON with an args list")
        if not (isinstance(folders, list) and isinstance(files, list) and all(f in files for f in folders)):
            return self.reply(route, 400, "bad folder list")
        why = check_args(tool, args, files)
        approved = why == NOT_LISTED and self.server.ctx["cfg"]["broker"] is not None
        grants = self.server.ctx["approved"].commands(name, self.who, tool) if approved else []
        if approved:
            why = check_args(tool, args, files, [g["words"] for g in grants])
        if why:
            return self.reply(route, 403, why)
        # Only a command the owner approved with the project folder runs inside the caller's project.
        project = any(g["project"] and args[:len(g["words"])] == g["words"] for g in grants)
        if project and sent_project is None:
            return self.reply(route, 428, "send the project folder")  # the client sends it and calls again
        if sent_project is not None and not (project and sent_project in files and sent_project not in folders):
            return self.reply(route, 400, "the project folder was not approved for this command")
        inbox, outbox = self.box("in"), self.box("out")
        if not all(os.path.isfile(os.path.join(inbox, f)) for f in files):
            return self.reply(route, 400, "unknown file id")
        job = tempfile.mkdtemp(dir=self.box("job"))
        work = os.path.join(job, sent_project) if project else job  # where the tool runs
        try:
            try:
                if project:
                    os.rename(os.path.join(inbox, sent_project), work)
                    unpack(work, self.server.ctx["cfg"]["max_upload"])
                for f in files:
                    if f != sent_project:
                        os.rename(os.path.join(inbox, f), os.path.join(work, f))
                for f in folders:
                    unpack(os.path.join(work, f), self.server.ctx["cfg"]["max_upload"])
            except (tarfile.TarError, OSError, TypeError, ValueError):
                return self.reply(route, 400, "a folder sent along could not be unpacked: plain files and folders only")
            before = {fn: os.stat(os.path.join(work, fn)).st_mtime_ns for fn in os.listdir(work)}
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": os.environ.get("HOME", "/nonexistent"),
                   "LANG": "C.UTF-8"}
            try:
                # ponytail: output arrives when the tool exits; stream it if long jobs need live progress
                done = subprocess.run([tool["command"], *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                      capture_output=True, timeout=tool["timeout"])
            except subprocess.TimeoutExpired:
                return self.reply(route, 504, "the tool took too long")
            except OSError:
                return self.reply(route, 502, "the tool could not be started")
            made = []
            # New files, and uploads the tool wrote over, go back to the caller.
            # ponytail: only files at the top of the job folder come back; add folders if a tool needs them
            for fn in sorted(os.listdir(work)):
                src = os.path.join(work, fn)
                if (os.path.isfile(src) and not os.path.islink(src)
                        and before.get(fn) != os.stat(src).st_mtime_ns):
                    fid = secrets.token_hex(16)
                    os.rename(src, os.path.join(outbox, fid))
                    made.append({"id": fid, "name": fn})
        finally:
            shutil.rmtree(job, ignore_errors=True)
        self.send_json(200, {"exit": done.returncode, "files": made,
                             "stdout": done.stdout[-MAX_OUTPUT:].decode(errors="replace"),
                             "stderr": done.stderr[-MAX_OUTPUT:].decode(errors="replace")})
        self.audit(self.who, route, 200, f"exit={done.returncode}" + (" approved on the web" if approved else "")
                   + (" in the project folder" if project else ""))

    def mcp(self, name, rest, query):
        m = self.server.ctx["cfg"]["mcp"].get(name)
        route = "mcp:" + name if m else "mcp"
        if not m or self.who not in m["callers"]:
            return self.reply(route, 403, "not allowed")
        if ".." in urllib.parse.unquote(rest).split("/") or re.search(r"%(2f|5c)", rest, re.I) or "\\" in rest:
            return self.reply(route, 400, "bad path")
        body = None
        if self.headers.get("Content-Length", "").strip() not in ("", "0"):
            body = self.read_body(MAX_MCP_BODY)
            if body is None:
                self.close_connection = True
                return self.reply(route, 413, "body too large")
        u = m["url"]
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in DROP_IN and k.lower() != (m["header"] or "").lower()}
        headers["Host"] = u.netloc
        if m["header"]:
            try:
                with open(m["value_file"]) as f:  # read per request: a rotated key needs no restart
                    headers[m["header"]] = f.read().strip()
            except OSError:
                return self.reply(route, 502, "key not available on the bellhop")
        target = (u.path.rstrip("/") + rest or "/") + ("?" + query if query else "")
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=600,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=600)
        try:
            conn.request(self.command, target, body=body, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException):
            conn.close()
            return self.reply(route, 502, "MCP server unavailable")
        self.broker(resp, conn)
        self.audit(self.who, route, resp.status)

    def broker(self, resp, conn):
        """Stream the reply through, so server-sent events stay live. Same loop as broker_front."""
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in DROP_OUT:
                self.send_header(k, v)
        length = resp.getheader("Content-Length")
        chunked = length is None and resp.status not in (204, 304)
        if length is not None:
            self.send_header("Content-Length", length)
        elif chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            while True:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
                self.wfile.flush()
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            self.close_connection = True
        finally:
            conn.close()


def build_server(config, bind=None, **overrides):
    """Configured, not yet serving. Overrides (tests): audit_out, whois."""
    cfg = load(config)
    os.makedirs(cfg["spool"], mode=0o700, exist_ok=True)
    host, _, port = (bind or cfg["listen"]).rpartition(":")
    ctx = {"cfg": cfg, "whois": Whois(), "approved": Approved(cfg)}
    ctx.update(overrides)
    return BrokerServer((host, int(port)), Handler, ctx)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="server.py")
    ap.add_argument("--config", default="/etc/bellhop/bellhop.toml")
    ap.add_argument("--bind", help="HOST:PORT, overrides bellhop.listen")
    ap.add_argument("--requests", action="store_true", help="list install requests that are waiting")
    ap.add_argument("--done", metavar="ID", help="remove a handled install request")
    ap.add_argument("--check", action="store_true", help="this bellhop's health: units, certificate, settings")
    args = ap.parse_args(argv)
    if args.check:
        sys.exit(0 if check(load(args.config)) else 1)
    if args.requests or args.done:
        cfg = load(args.config)
        items = waiting(cfg)
        if args.done:
            with open(os.path.join(cfg["spool"], "requests.jsonl"), "w") as f:
                f.writelines(json.dumps(i) + "\n" for i in items if i["id"] != args.done)
            items = [i for i in items if i["id"] != args.done]
        for i in items:
            print(f"{i['id']}  {i['at']}  {i['who']}  {i['kind']}  {i['name']}  {i['source']}  {i['note']}".rstrip())
        print(f"{len(items)} request(s) waiting")
        return
    srv = build_server(args.config, args.bind)
    cfg = srv.ctx["cfg"]
    print(f"bellhop on {srv.server_address[0]}:{srv.server_address[1]}: tools "
          f"{sorted(cfg['tools'])}, mcp {sorted(cfg['mcp'])}, callers by {cfg['identity']}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
