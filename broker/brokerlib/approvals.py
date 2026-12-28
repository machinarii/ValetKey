"""broker-side TOTP pairing and immutable, expiring proposals: a new bearer route, a machine
joining an existing route (nothing else about that route changes), or one more command for a
tool on a bellhop, or a newer release of such a tool (both kept here; the bellhop fetches its
list, the broker never reaches out to it), or the tool list of an MCP server behind a route."""
import base64
import datetime
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
import urllib.parse

from . import sigv4
from .approval_rpc import LASTS, LIMIT, TOO_MANY, USED_CODE, VAULT_SOURCE, WRONG_CODE
from .routes import (GRANT_SUFFIXES, join_binding, load_entry_config, load_routes, new_kind, proposed_api,
                     spec_binding,
                     ROUTE_NAME_RE, RoutesError)


BELLHOP_WORD = re.compile(r"[a-z0-9][a-z0-9:._-]{0,39}")  # a subcommand word: no option, no path, no value
MAX_BELLHOP_GRANTS = 50  # per bellhop: the list must fit one reply (approval_rpc.LIMIT)
# A tool update names a fixed place and one exact release: never a command, an address or a range.
UPDATE_SOURCE = re.compile(r"npm:(@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{0,60}")
UPDATE_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
# A ValetKey update names a GitHub repository and one commit: the machine fetches that commit itself.
CODE_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.+$)[A-Za-z0-9._-]{1,100}")
CODE_COMMIT = re.compile(r"[0-9a-f]{40}")
INSTALL_FITS = ("local", "broker", "bellhop", "project", "no")  # bellhop/known-tools.toml
UPDATE_WAITS = 7 * 86400  # an update proposal comes from a timer, not from someone who hands over a link
# An MCP server's tool list: at most this many tools, each with a plain name and one of the
# three groups access_check sorts tools into.
MAX_PINNED, PINNED_TOOL = 300, re.compile(r"[A-Za-z0-9_.:/-]{1,64}")
BROKER = "-"  # the proposer of a tool list: the broker's own daily check, not a machine


def how_long(lasts):
    return f"for {LASTS[lasts]}" if lasts else "until you remove it"


def tool_diff(old, new):
    """What changed between the approved tool list and the one the server gives now."""
    old = old or {}
    return {"first": not old, "total": len(new),
            "added": {k: v for k, v in sorted(new.items()) if k not in old},
            "removed": sorted(k for k in old if k not in new),
            "changed": {k: v for k, v in sorted(new.items()) if k in old and old[k] != v}}


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def totp(seed, counter):
    mac = hmac.digest(seed, counter.to_bytes(8, "big"), "sha1")
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1_000_000:06d}"


DEFAULT_IDLE_MINUTES = 10


class Approvals:
    """Single serialized worker. SQLite holds identifiers and policy metadata, never TOTP seeds."""
    def __init__(self, database, key, routes, owners, install, clock=time.time):
        self.db = sqlite3.connect(database, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.console_sessions = {}
        self.console_challenges = {}
        self.ceremonies = {}
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS console_device (
            name TEXT, stable TEXT, pairing TEXT NOT NULL, browser TEXT NOT NULL,
            first_login INTEGER NOT NULL, minutes INTEGER NOT NULL,
            action TEXT NOT NULL DEFAULT 'logout', zone TEXT NOT NULL DEFAULT 'UTC',
            credential BLOB, recovery BLOB, PRIMARY KEY(name,stable)
          );
          CREATE TABLE IF NOT EXISTS owner_password (
            id INTEGER PRIMARY KEY CHECK(id = 1), salt BLOB NOT NULL, verifier BLOB NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0, until_time INTEGER NOT NULL DEFAULT 0
          );
          CREATE TABLE IF NOT EXISTS owner (
            name TEXT PRIMARY KEY, active TEXT, ticket TEXT, expires INTEGER,
            last_step INTEGER DEFAULT -1, failures INTEGER DEFAULT 0, until_time INTEGER DEFAULT 0
          );
          CREATE TABLE IF NOT EXISTS proposal (
            id TEXT PRIMARY KEY, node TEXT, spec TEXT, expires INTEGER, state TEXT, approver TEXT
          );
          CREATE TABLE IF NOT EXISTS bellhop_grant (
            id TEXT PRIMARY KEY, node TEXT, tool TEXT, words TEXT, asker TEXT, until INTEGER, approver TEXT
          );
          CREATE TABLE IF NOT EXISTS bellhop_update (
            id TEXT PRIMARY KEY, node TEXT, tool TEXT, source TEXT, version TEXT, until INTEGER, approver TEXT
          );
        """)
        if "project" not in {r[1] for r in self.db.execute("PRAGMA table_info(bellhop_grant)")}:  # added in 0.7.3
            self.db.execute("ALTER TABLE bellhop_grant ADD COLUMN project INTEGER DEFAULT 0")
        if len(key) != 32:
            raise ValueError("invalid approval master key")
        self.key, self.routes, self.owners = key, Path(routes), Path(owners)
        self.install, self.clock = install, clock
        self.grants = self.routes.parent / "approved-routes.d"

    def policy(self):
        routes = load_routes(self.routes, self.clock())
        owners = load_entry_config(self.owners)
        routes.validate_owners(owners.owner_nodes)
        return routes, owners

    def open_pairing(self, who):
        _, conf = self.policy()
        if who not in conf.owner_nodes or not ROUTE_NAME_RE.fullmatch(who):
            raise Refused(403, "select a configured approver device")
        ticket = secrets.token_hex(20)
        self.db.execute("""INSERT INTO owner(name,ticket,expires) VALUES(?,?,?)
            ON CONFLICT(name) DO UPDATE SET ticket=excluded.ticket, expires=excluded.expires""",
                        (who, ticket, int(self.clock()) + 600))
        return ticket

    def pairing_expires(self, who, ticket):
        row = self.db.execute("SELECT expires FROM owner WHERE name=? AND ticket=?", (who, ticket)).fetchone()
        return row["expires"] if row else 0

    def seed(self, who, ticket):
        return hmac.digest(self.key, f"valetkey-totp-v1/{who}/{ticket}".encode(), "sha256")[:20]

    def authenticate(self, who, seed, code):
        now = int(self.clock())
        owner = self.db.execute("SELECT * FROM owner WHERE name=?", (who,)).fetchone()
        if owner["failures"] >= 5 and now < owner["until_time"]:
            raise Refused(429, TOO_MANY)
        step = now // 30
        well_formed = isinstance(code, str) and re.fullmatch("[0-9]{6}", code)
        for counter in (step, step - 1, step + 1):
            if well_formed and counter >= 0 and hmac.compare_digest(totp(seed, counter), code):
                if counter <= owner["last_step"]:  # the right code a second time: no guess, so no failure
                    raise Refused(403, USED_CODE)
                self.db.execute("UPDATE owner SET last_step=?, failures=0, until_time=0 WHERE name=?",
                                (counter, who))
                return
        failures = owner["failures"] if now < owner["until_time"] else 0
        self.db.execute("UPDATE owner SET failures=?, until_time=? WHERE name=?",
                        (failures + 1, now + 300, who))
        raise Refused(403, WRONG_CODE)

    def pair(self, who, rid, code=None):
        _, conf = self.policy()
        row = self.db.execute("SELECT * FROM owner WHERE name=? AND ticket=?", (who, rid)).fetchone()
        if who not in conf.owner_nodes or not row or row["expires"] <= self.clock():
            raise Refused(404, "pairing link expired or unavailable")
        seed = self.seed(who, rid)
        if code is None:
            label = urllib.parse.quote(f"ValetKey:{who}@{conf.tailnet_name}", safe="")
            secret = base64.b32encode(seed).decode().rstrip("=")
            return f"otpauth://totp/{label}?secret={secret}&issuer=ValetKey&algorithm=SHA1&digits=6&period=30"
        self.authenticate(who, seed, code)
        self.db.execute("UPDATE owner SET active=ticket, ticket=NULL WHERE name=?", (who,))
        self.db.execute("DELETE FROM console_device WHERE name=?", (who,))
        return "Authenticator paired\nSign in with your ValetKey owner password and a fresh code for this device."

    def granted(self, stem):
        return any((self.grants / (stem + suffix)).exists() for suffix in GRANT_SUFFIXES)

    def sweep(self):
        """Remove approvals whose time has run out, so the route or join can be asked for again."""
        for file in self.grants.glob("*.grant*"):
            try:
                if json.loads(file.read_bytes()).get("until", float("inf")) <= self.clock():
                    file.unlink()
            except (ValueError, AttributeError, TypeError):
                pass  # load_routes reports a damaged grant

    def propose(self, who, spec):
        self.sweep()
        routes, _ = self.policy()
        if isinstance(spec, dict) and "valetkey" in spec:
            spec = self.code_spec(routes, who, spec)
        elif who == BROKER:
            pass  # tools_seen built and checked it
        elif isinstance(spec, dict) and "bellhop" in spec:
            spec = self.bellhop_spec(routes, who, spec)
        elif isinstance(spec, dict) and "vault" in spec:
            if who not in routes.vault_nodes:
                raise Refused(403, "only a configured vault machine can propose a Vaultwarden update")
            if spec.get("vault") != "update" or set(spec) != {"vault", "from", "to", "released"}:
                raise Refused(400, "expected the running and the new Vaultwarden version and the release date")
            # Kept in the form of a tool update: the vault names two versions, never an image or a command.
            spec = self.update_spec(who, {"bellhop": "update", "tool": "vaultwarden", "source": VAULT_SOURCE,
                                          "from": spec["from"], "to": spec["to"], "released": spec["released"]},
                                    VAULT_SOURCE.__eq__)
        elif who not in routes.agent_nodes:
            raise Refused(403, "only configured agent machines can propose routes")
        elif isinstance(spec, dict) and set(spec) == {"join"}:
            spec = self.join_spec(routes, who, spec["join"])
        else:
            try:
                route = proposed_api(spec, who)
            except RoutesError as exc:
                raise Refused(400, str(exc)) from None
            if route.name in routes.api or self.granted(route.name):
                raise Refused(409, "route name already exists")
            spec = dict(spec, methods=route.methods, paths=route.paths,
                        **({"tools": route.tools} if route.tools else {}))
        now = int(self.clock())
        self.db.execute("DELETE FROM proposal WHERE expires<=? AND state NOT IN ('installing','recovery')",
                        (now,))
        encoded = json.dumps(spec, sort_keys=True)
        if "code" in spec:  # the branch moved on: only its newest commit waits for the owner ("code" sorts first)
            self.db.execute("DELETE FROM proposal WHERE node=? AND state='pending' AND spec LIKE '{\"code\":%' "
                            "AND spec<>?", (who, encoded))
        row = self.db.execute("SELECT id, state FROM proposal WHERE node=? AND spec=? AND state IN "
                              "('pending','rejected')", (who, encoded)).fetchone()
        if row and row["state"] == "rejected":  # held until the rejected request would have run out
            raise Refused(403, "the owner rejected this request")
        if row:
            return row["id"]
        if self.db.execute("SELECT count(*) FROM proposal WHERE node=?", (who,)).fetchone()[0] >= 20:
            raise Refused(429, "too many recent proposals")
        rid = secrets.token_hex(20)
        waits = (UPDATE_WAITS if spec.get("bellhop") in ("update", "install") or "mcp" in spec or "code" in spec
                 else 900)
        self.db.execute("INSERT INTO proposal VALUES(?,?,?,?,?,NULL)", (rid, who, encoded, now + waits, "pending"))
        return rid

    def tool_pin(self, name):
        """The tool list the owner approved for a route's MCP server ({name: group}), or None."""
        try:
            return json.loads((self.grants / (name + ".tools")).read_bytes())["tools"]
        except FileNotFoundError:
            return None

    def tools_seen(self, org, name, tools):
        """The read service's daily look at a route's MCP server. A list that differs from the
        approved one (or a first list) becomes a proposal for the owner; the same list does not."""
        routes, _ = self.policy()
        route = routes.api.get(name) if isinstance(name, str) else None
        if (not route or route.org != org or route.model or route.github_repo or not isinstance(tools, dict) or len(tools) > MAX_PINNED
                or not all(isinstance(k, str) and PINNED_TOOL.fullmatch(k) and v in ("read", "change", "delete")
                           for k, v in tools.items())):
            raise Refused(400, "expected an API route and the tools its server lists")
        for row in self.db.execute("SELECT id, spec FROM proposal WHERE node=? AND state='pending'",
                                   (BROKER,)).fetchall():
            old = json.loads(row["spec"])
            if old.get("mcp") == name and old["tools"] != tools:  # the list moved on: the older question is void
                self.db.execute("DELETE FROM proposal WHERE id=?", (row["id"],))
        if tools == self.tool_pin(name):
            return None
        return self.propose(BROKER, {"mcp": name, "org": org, "upstream": route.upstream, "tools": tools})

    def bellhop_spec(self, routes, who, spec):
        """What the owner approves when a bellhop asks to run one more command of a tool for one
        agent machine. The bellhop has already checked it against its own rules, and checks again
        on every call; the broker only keeps the owner's answer."""
        if who not in routes.bellhop_nodes:
            raise Refused(403, "only a configured bellhop can propose a command")
        if spec.get("bellhop") == "update":
            return self.update_spec(who, spec)
        if spec.get("bellhop") == "install":
            return self.install_spec(routes, who, spec)
        tool, words, asker, why = (spec.get(k) for k in ("tool", "words", "asker", "why"))
        project = spec.get("project", False)  # the command also takes the asker's whole project folder
        if (set(spec) - {"project"} != {"bellhop", "tool", "words", "asker", "why"} or spec["bellhop"] != "command"
                or ("project" in spec and project is not True)
                or not all(isinstance(x, str) and ROUTE_NAME_RE.fullmatch(x) for x in (tool, asker))
                or not isinstance(words, list) or not 1 <= len(words) <= 4
                or not all(isinstance(w, str) and BELLHOP_WORD.fullmatch(w) for w in words)
                or not isinstance(why, str) or not 0 < len(why) <= 200 or not (why.isascii() and why.isprintable())):
            raise Refused(400, "expected a tool, the first 1 to 4 plain words of the command, the asking "
                          "machine and a short reason")
        if asker not in routes.agent_nodes:
            raise Refused(403, "the asking machine is not a configured agent machine")
        if any((g["tool"], g["words"], g["asker"], g["project"]) == (tool, words, asker, project)
               for g in self.bellhop_grants(who)):
            raise Refused(409, "that command is already approved for that machine")
        return spec

    def code_spec(self, routes, who, spec):
        """A newer commit of ValetKey's own code on the broker, a bellhop or the vault machine. The
        machine found it in its repository and installs it itself; this keeps what the owner is
        shown: the repository, the two commits and the titles of what lies between."""
        role = ("broker" if who == BROKER else "bellhop" if who in routes.bellhop_nodes else
                "vault" if who in routes.vault_nodes else None)
        if not role:
            raise Refused(403, "only the broker, a configured bellhop or the vault machine can propose a ValetKey update")
        repo, old, new, count, titles = (spec.get(k) for k in ("repo", "from", "to", "count", "titles"))
        if (set(spec) != {"valetkey", "repo", "from", "to", "count", "titles"} or spec["valetkey"] != "update"
                or not all(isinstance(x, str) for x in (repo, old, new)) or not CODE_REPO.fullmatch(repo)
                or not CODE_COMMIT.fullmatch(new) or old == new or not (old == "" or CODE_COMMIT.fullmatch(old))
                or type(count) is not int or not 0 <= count <= 100000
                or not isinstance(titles, list) or len(titles) > 10
                or not all(isinstance(t, str) and 0 < len(t) <= 120 and t.isascii() and t.isprintable()
                           for t in titles)):
            raise Refused(400, "expected a repository, the installed and the new commit, how many commits "
                          "lie between and up to 10 of their titles")
        if any((u["tool"], u["version"]) == ("valetkey", new) for u in self.bellhop_updates(who)):
            raise Refused(409, "that update is already approved")
        return {"code": role, "repo": repo, "from": old, "to": new, "count": count, "titles": titles}

    def update_spec(self, who, spec, source=UPDATE_SOURCE.fullmatch):
        """A newer release of a tool on the bellhop: which tool, from where, and the two versions."""
        try:
            fields = [spec[k] for k in ("tool", "source", "from", "to", "released")]
            ok = (set(spec) == {"bellhop", "tool", "source", "from", "to", "released"}
                  and all(isinstance(x, str) for x in fields) and ROUTE_NAME_RE.fullmatch(spec["tool"])
                  and source(spec["source"]) and spec["from"] != spec["to"]
                  and all(UPDATE_VERSION.fullmatch(spec[k]) for k in ("from", "to"))
                  and re.fullmatch("[0-9]{4}-[0-9]{2}-[0-9]{2}", spec["released"])
                  and datetime.date.fromisoformat(spec["released"]))
        except (KeyError, ValueError):
            ok = False
        if not ok:
            raise Refused(400, "expected a tool, its source, the installed and the new version and the release date")
        if any((u["tool"], u["version"]) == (spec["tool"], spec["to"]) for u in self.bellhop_updates(who)):
            raise Refused(409, "that update is already approved")
        return spec

    def install_spec(self, routes, who, spec):
        """An agent asked for a tool on the bellhop: its name, the npm package it installs from, the
        asking machine, the reason, and how well the tool fits (from the bellhop's known-tools list)."""
        tool, source, asker, why = (spec.get(k) for k in ("tool", "source", "asker", "why"))
        if (set(spec) - {"fits"} != {"bellhop", "tool", "source", "asker", "why"}
                or spec.get("fits", "bellhop") not in INSTALL_FITS
                or not all(isinstance(x, str) for x in (tool, source, asker, why)) or not ROUTE_NAME_RE.fullmatch(tool)
                or not UPDATE_SOURCE.fullmatch(source) or not ROUTE_NAME_RE.fullmatch(asker)
                or not 0 < len(why) <= 200 or not (why.isascii() and why.isprintable())):
            raise Refused(400, "expected a tool, its npm package, the asking machine and a short reason")
        if asker not in routes.agent_nodes:
            raise Refused(403, "the asking machine is not a configured agent machine")
        if any(i["source"] == source for i in self.bellhop_installs(who)):
            raise Refused(409, "that tool is already approved for installing")
        return spec

    def bellhop_installs(self, who):
        """Tools the owner approved for installing on one bellhop: kept a week, for the bellhop to fetch."""
        self.db.execute("DELETE FROM bellhop_update WHERE until<=?", (int(self.clock()),))
        return [dict(id=r["id"], tool=r["tool"], source=r["source"]) for r in self.db.execute(
            "SELECT * FROM bellhop_update WHERE node=? AND version='' ORDER BY rowid", (who,)).fetchall()]

    def bellhop_updates(self, who):
        """The updates the owner approved for one bellhop. Each is kept a week, for the bellhop to fetch."""
        routes, _ = self.policy()
        if who != BROKER and who not in routes.bellhop_nodes + routes.vault_nodes:
            raise Refused(403, "only a configured bellhop or vault machine can read its approved updates")
        self.db.execute("DELETE FROM bellhop_update WHERE until<=?", (int(self.clock()),))
        return [dict(id=r["id"], tool=r["tool"], source=r["source"], version=r["version"]) for r in
                self.db.execute("SELECT * FROM bellhop_update WHERE node=? AND version<>'' ORDER BY rowid",
                                (who,)).fetchall()]  # an empty version is an install: bellhop_installs

    def updates_waiting(self, who):
        """What an agent machine may know about the updates that wait for the owner, so it can hand
        over the link: the machine, what would be updated, the two versions and the request's id.
        Commit titles stay out: they are the pusher's text, and an agent would read them."""
        routes, _ = self.policy()
        if who not in routes.agent_nodes:
            raise Refused(403, "only configured agent machines can list the updates that wait")
        found = []
        for r in self.db.execute("SELECT * FROM proposal WHERE state='pending' AND expires>? ORDER BY rowid DESC",
                                 (int(self.clock()),)).fetchall():
            s = json.loads(r["spec"])
            if "code" in s:
                found.append({"id": r["id"], "machine": "broker" if s["code"] == "broker" else r["node"],
                              "what": "valetkey", "from": s["from"][:7], "to": s["to"][:7]})
            elif s.get("bellhop") == "update":
                found.append({"id": r["id"], "machine": r["node"], "what": s["tool"], "from": s["from"], "to": s["to"]})
        return found[:20]

    def pending(self, who, *, overview=False):
        """Summaries for the owner inbox. Full specifications stay on individual review pages."""
        _, conf = self.policy()
        if who not in conf.owner_nodes:
            raise Refused(403, "approver device required")
        rows = self.db.execute("SELECT * FROM proposal WHERE state='pending' AND expires>? ORDER BY rowid DESC",
                               (int(self.clock()),)).fetchall()
        if overview:
            # Reserve space for the RPC envelope. Never include tool manifests or URLs.
            remaining = LIMIT - 128
            items = []
            for r in sorted(rows, key=lambda row: row["expires"]):
                spec = json.loads(r["spec"])
                summary = {k:spec[k] for k in ("name","join","mcp","bellhop","tool","code") if k in spec}
                item = dict(id=r["id"], node=r["node"], expires=r["expires"], spec=summary)
                remaining -= len(json.dumps(item)) + 2
                if remaining < 0:
                    break
                items.append(item)
            return dict(total=len(rows), items=items)
        found = [dict(id=r["id"], node=r["node"], spec=json.loads(r["spec"])) for r in rows]
        for p in found:  # a tool list can be long: the page gets the count of what changed, not the list
            if "mcp" in p["spec"]:
                diff = tool_diff(self.tool_pin(p["spec"]["mcp"]), p["spec"]["tools"])
                p["spec"] = {"mcp": p["spec"]["mcp"], "first": diff["first"], "total": diff["total"],
                             "added": len(diff["added"]), "removed": len(diff["removed"]),
                             "can_change": sum(v != "read" for v in {**diff["added"], **diff["changed"]}.values())}
            elif "bellhop" not in p["spec"] and "code" not in p["spec"]:
                p["spec"] = {k:p["spec"][k] for k in ("name","join","upstream") if k in p["spec"]}
        return found[:20]

    def bellhop_grants(self, who=None):
        """The approved commands of one bellhop, as that bellhop fetches them; all of them for the console."""
        routes, _ = self.policy()
        if who is not None and who not in routes.bellhop_nodes + routes.vault_nodes:  # a vault has none
            raise Refused(403, "only a configured bellhop can read its approved commands")
        self.db.execute("DELETE FROM bellhop_grant WHERE until>0 AND until<=?", (int(self.clock()),))
        rows = self.db.execute("SELECT * FROM bellhop_grant ORDER BY rowid").fetchall()
        return [dict(id=r["id"], tool=r["tool"], words=json.loads(r["words"]), asker=r["asker"], until=r["until"],
                     project=bool(r["project"]),
                     **({"node": r["node"], "approver": r["approver"]} if who is None else {}))
                for r in rows if who in (None, r["node"]) and r["node"] in routes.bellhop_nodes
                and r["asker"] in routes.agent_nodes]

    def remove_bellhop_grant(self, rid):
        """Console only. `rid` is the approval's ID or its first characters, if they name one approval."""
        found = [g["id"] for g in self.bellhop_grants() if isinstance(rid, str) and len(rid) >= 6
                 and g["id"].startswith(rid)]
        if len(found) != 1:
            raise Refused(404, "no single approved command with that ID")
        self.db.execute("DELETE FROM bellhop_grant WHERE id=?", found)
        return "Removed"

    def join_spec(self, routes, who, name):
        """What the owner approves when a machine joins an existing route: the route as it is now."""
        route = routes.api.get(name) if isinstance(name, str) and ROUTE_NAME_RE.fullmatch(name) else None
        if not route or route.model or route.github_repo:
            raise Refused(404, "no API route with that name")
        if who in route.nodes or self.granted(f"{name}+{who}"):
            raise Refused(409, "this machine already uses that route")
        return dict(join_binding(route), join=name, methods=list(route.methods), paths=list(route.paths),
                    nodes=list(route.nodes), **({"tools": route.tools} if route.tools else {}))

    def review(self, who, rid):
        _, conf = self.policy()
        if who not in conf.owner_nodes:
            raise Refused(403, "approver device required")
        row = self.db.execute("SELECT * FROM proposal WHERE id=?", (rid,)).fetchone()
        if not row or row["expires"] <= self.clock():
            raise Refused(404, "approval link expired or unavailable")
        spec = json.loads(row["spec"])
        return dict(node=row["node"], spec=spec, state=row["state"], expires=row["expires"],
                    **({"diff": tool_diff(self.tool_pin(spec["mcp"]), spec["tools"])} if "mcp" in spec else {}))

    @staticmethod
    def stem(node, spec):
        return f"{spec['join']}+{node}" if "join" in spec else spec["name"]

    def grant_file(self, rid, node, spec, until=None):
        if "join" in spec:
            obj = {"request": rid, "node": node, "join": spec["join"], "bind": spec_binding(spec)}
        else:
            obj = {"request": rid, "node": node, "spec": spec}
        if until:
            obj["until"] = until
        limited = until or ("join" not in spec and ("tools" in spec or spec.get("auth") == "oauth"))
        aws = "join" not in spec and sigv4.scope(spec.get("auth"))
        new = "join" not in spec and new_kind(spec)
        path = self.grants / (self.stem(node, spec) + (
            ".grant3" if new else ".grant2" if aws else ".grant" if limited else ".json"))
        return path, json.dumps(obj, sort_keys=True).encode()

    def sync_grants(self):
        fd = os.open(self.grants, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def restore(self, rid, node, spec):
        for suffix in GRANT_SUFFIXES:
            path = self.grants / (self.stem(node, spec) + suffix)
            if path.exists():
                try:  # this proposal's own grant, with or without an end time
                    mine = dict(json.loads(path.read_bytes()), until=0) == dict(
                        json.loads(self.grant_file(rid, node, spec)[1]), until=0)
                except (ValueError, TypeError):
                    mine = False
                if not mine:
                    raise Refused(409, "grant changed; broker administrator recovery required")
                path.unlink()
        self.sync_grants()
        if not self.install(spec["org"], None):
            raise Refused(503, "restoring prior configuration requires broker administrator attention")
        self.db.execute("UPDATE proposal SET state='failed' WHERE id=?", (rid,))

    def recover(self):
        for row in self.db.execute("SELECT * FROM proposal WHERE state IN ('installing','recovery')").fetchall():
            self.restore(row["id"], row["node"], json.loads(row["spec"]))

    def paired(self, who):
        owner = self.db.execute("SELECT active FROM owner WHERE name=?", (who,)).fetchone()
        if not owner or not owner["active"]:
            raise Refused(403, f"{who} has no paired authenticator. On the broker, run: "
                               f"sudo valetkey-broker approval pair {who} - then open the link it prints on this device")
        return owner["active"]

    def reject(self, who, rid):
        """The owner says no. It takes no code, since a no opens nothing. The same request from the
        same machine is refused until this one would have run out, so it is not simply asked again."""
        if self.review(who, rid)["state"] != "pending":
            raise Refused(409, "proposal can no longer be rejected")
        self.db.execute("UPDATE proposal SET state='rejected' WHERE id=? AND state='pending'", (rid,))
        return "Request rejected\nNothing was opened. The same request is refused until this link would have expired."

    # What the page shows after a yes or a no: the result, a sentence under it, and for a route a
    # last line. Names between backticks are set as names on the page.
    def approve(self, who, rid, code, lasts=0, *, session_verified=False):
        def authorize():
            if not session_verified:
                self.authenticate(who, self.seed(who, self.paired(who)), code)

        if type(lasts) is not int or lasts not in LASTS:
            raise Refused(400, "choose how long the access lasts from the list")
        self.sweep()
        proposal = self.review(who, rid)
        if proposal["state"] == "active":
            return "Already approved\nNothing changed. This access was already active."
        if proposal["state"] != "pending":
            raise Refused(409, "proposal can no longer be approved")
        spec, node = proposal["spec"], proposal["node"]
        routes, _ = self.policy()
        if "mcp" in spec:
            # From now on the read service refuses a call to any tool of this server that is not on
            # this list. It reads the file when asked, so nothing is installed or restarted.
            route = routes.api.get(spec["mcp"])
            if node != BROKER or not route or (route.org, route.upstream) != (spec["org"], spec["upstream"]):
                raise Refused(409, "route changed; proposal cannot be applied")
            authorize()
            path = self.grants / (spec["mcp"] + ".tools")
            with tempfile.NamedTemporaryFile(dir=self.grants, delete=False) as f:
                f.write(json.dumps({"request": rid, "tools": spec["tools"]}, sort_keys=True).encode())
                f.flush()
                os.fchmod(f.fileno(), 0o644)
                os.fsync(f.fileno())
            os.replace(f.name, path)
            self.sync_grants()
            self.db.execute("UPDATE proposal SET state='active', approver=? WHERE id=?", (who, rid))
            return ("Tools approved\nThe agent can use the tools you checked. A tool this server adds later is "
                    "refused until you approve it.")
        if "code" in spec:
            # The answer is kept; the machine fetches it and installs that commit from its own repository.
            role = spec["code"]
            if not (node == BROKER if role == "broker" else node in getattr(routes, role + "_nodes")):
                raise Refused(409, "machine policy changed; proposal cannot be applied")
            authorize()
            self.db.execute("INSERT INTO bellhop_update VALUES(?,?,?,?,?,?,?)", (
                rid, node, "valetkey", "git:" + spec["repo"], spec["to"], int(self.clock()) + UPDATE_WAITS, who))
            self.db.execute("UPDATE proposal SET state='active', approver=? WHERE id=?", (who, rid))
            return (f"Update approved\nThe {role} installs it within the hour, and puts its previous code back "
                    "if it does not come up. Nothing more to do.")
        if "bellhop" in spec:
            # Nothing is installed and no route changes: the answer is kept, and the bellhop fetches it.
            update = spec["bellhop"] == "update"  # an update is for the bellhop itself: no asking machine
            vault = spec.get("source") == VAULT_SOURCE  # then the asking machine is the vault, not a bellhop
            if node not in (routes.vault_nodes if vault else routes.bellhop_nodes) or not update and (
                    spec["asker"] not in routes.agent_nodes or spec["bellhop"] == "command"
                    and len(self.bellhop_grants(node)) >= MAX_BELLHOP_GRANTS):
                raise Refused(409, "bellhop or agent policy changed, or too many commands are approved; "
                              "proposal cannot be applied")
            authorize()
            if spec["bellhop"] == "install":  # the newest release of that package, fetched by the bellhop
                self.db.execute("INSERT INTO bellhop_update VALUES(?,?,?,?,?,?,?)", (
                    rid, node, spec["tool"], spec["source"], "", int(self.clock()) + UPDATE_WAITS, who))
                self.db.execute("UPDATE proposal SET state='active', approver=? WHERE id=?", (who, rid))
                return (f"Install approved\nThe bellhop installs {spec['source'].partition(':')[2]} within the hour. "
                        f"Then, at the bellhop's console, sign it in and add [tool.{spec['tool']}] to bellhop.toml "
                        "so agents can call it.")
            if update:
                self.db.execute("INSERT INTO bellhop_update VALUES(?,?,?,?,?,?,?)", (
                    rid, node, spec["tool"], spec["source"], spec["to"], int(self.clock()) + UPDATE_WAITS, who))
                self.db.execute("UPDATE proposal SET state='active', approver=? WHERE id=?", (who, rid))
                return ("Update approved\nThe vault installs it within the hour. Vaultwarden stops for about a "
                        "minute; nothing more to do." if vault else
                        "Update approved\nThe bellhop installs it within the hour. Nothing more to do.")
            self.db.execute("INSERT INTO bellhop_grant(id,node,tool,words,asker,until,approver,project) "
                            "VALUES(?,?,?,?,?,?,?,?)", (
                rid, node, spec["tool"], json.dumps(spec["words"]), spec["asker"],
                int(self.clock()) + lasts if lasts else 0, who, int(spec.get("project") is True)))
            self.db.execute("UPDATE proposal SET state='active', approver=? WHERE id=?", (who, rid))
            return (f"Command allowed\n`{spec['asker']}` can run `{' '.join([spec['tool'], *spec['words']])}` "
                    + ("in its project folder " if spec.get("project") else "") + f"on the bellhop {how_long(lasts)}.")
        path, data = self.grant_file(rid, node, spec, int(self.clock()) + lasts if lasts else None)
        taken = self.granted(self.stem(node, spec))
        if "join" in spec:
            route = routes.api.get(spec["join"])
            if (node not in routes.agent_nodes or not route or route.model or route.github_repo or node in route.nodes
                    or join_binding(route) != spec_binding(spec) or taken):
                raise Refused(409, "agent or route policy changed; proposal cannot be applied")
        else:
            route = proposed_api(spec, node)
            if node not in routes.agent_nodes or route.name in routes.api or taken:
                raise Refused(409, "agent or route policy changed; proposal cannot be applied")
        authorize()
        if self.db.execute("SELECT 1 FROM proposal WHERE state IN ('installing','recovery')").fetchone():
            try:  # an earlier approval stopped halfway: put the previous routes back before anything new
                self.recover()
            except Exception:
                raise Refused(503, "an earlier route approval could not be undone yet; at the broker's console run "
                              f"sudo valetkey-broker check {spec['org']}, fix what it reports, then approve again")
        self.db.execute("UPDATE proposal SET state='installing', approver=? WHERE id=?", (who, rid))
        try:
            with tempfile.NamedTemporaryFile(dir=self.grants, delete=False) as f:
                tmp = Path(f.name)
                try:
                    f.write(data)
                    f.flush()
                    os.fchmod(f.fileno(), 0o644)
                    os.fsync(f.fileno())
                    os.link(tmp, path)
                finally:
                    tmp.unlink(missing_ok=True)
            self.sync_grants()
            if not self.install(spec["org"], route):
                raise Refused(503, "route installation failed; previous configuration restored")
        except Exception:
            self.db.execute("UPDATE proposal SET state='recovery' WHERE id=?", (rid,))
            self.restore(rid, node, spec)
            raise
        self.db.execute("UPDATE proposal SET state='active' WHERE id=?", (rid,))
        return (f"Access approved\n`{node}` can use the route `{route.name}` {how_long(lasts)}.")
