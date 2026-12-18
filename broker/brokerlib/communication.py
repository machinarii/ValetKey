"""Finite, directional communication grants. Only the serialized approval worker writes.
Trusted local adapters re-read the live policy before use. No messages or service keys here.
"""
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
import tomllib

from .approvals import Refused
from .jobs import enrolled
from .routes import load_routes

FILE = Path("communications") / "policy.json"
NAME = r"[a-z][a-z0-9-]{0,31}"
PEER = NAME + r"(?:/" + NAME + ")?"
HOURS = (1, 8, 24)
PURPOSES = {"conversation", "information", "work"}
RIGHTS = {"history", "model", "chat", "notify", "remind"}


def require(ok):
    if not ok:
        raise ValueError("Invalid communications policy")


def choices(items, allowed):
    require(isinstance(items, list) and all(isinstance(x, str) and x in allowed for x in items))
    require(len(items) == len(set(items)))
    return sorted(items)


def profiles(root, pins):
    try:
        with (root / "communications.toml").open("rb") as f:
            config = tomllib.load(f)
    except FileNotFoundError:
        return {}
    require(set(config) == {"peers", "profile"})
    peers = config["peers"]
    require(isinstance(peers, dict) and isinstance(config["profile"], dict))
    require(len(config["profile"]) <= 32 and len(peers) <= 64)
    for alias, node in peers.items():
        require(re.fullmatch(PEER, alias) and (node == "@service" or re.fullmatch(NAME, node)))
    result = {}
    for name, spec in config["profile"].items():
        require(re.fullmatch(NAME, name) and isinstance(spec, dict))
        require(set(spec) <= {"source", "target", "purposes", "replies", "rights", "destinations", "max_hours"})
        source, target = spec["source"], spec["target"]
        left, right = peers[source], peers[target]
        require(left != right)
        purposes = choices(spec.get("purposes", []), PURPOSES)
        rights = choices(spec.get("rights", []), RIGHTS)
        replies = spec.get("replies", "status")
        require(replies in ("status", "brief") and (purposes or rights))
        require(purposes or ("history" not in rights and replies == "status"))
        require("chat" not in rights or "model" in rights)
        require("remind" not in rights or "notify" in rights)
        dest = spec.get("destinations", [])
        require(isinstance(dest, list) and len(dest) <= 6 and all(re.fullmatch(NAME, d) for d in dest))
        require(len(set(dest)) == len(dest) and bool(dest) == ("notify" in rights))
        hours = spec.get("max_hours", 1)
        require(type(hours) is int and hours in HOURS)
        nodes = {n for n in (left, right) if n != "@service"}
        if not nodes <= pins.keys():
            continue
        result[name] = dict(profile=name, source=source, target=target, sender=left, receiver=right,
                            purposes=purposes, rights=rights, replies=replies, destinations=sorted(dest),
                            max_hours=hours, pins={n:pins[n] for n in nodes})
    return result


def read(root, pins):
    path = root / "approved-routes.d" / FILE
    plans = profiles(root, pins)
    try:
        state = json.loads(path.read_bytes())
    except FileNotFoundError:
        state = dict(version=0, grants={}, pending={}, history=[])
    return plans, state


def valid(row, plans, now):
    spec = row["spec"]
    return (type(row["expires"]) is int and row["expires"] > now
            and spec == plans.get(spec["profile"]))


def snapshot(root):
    """Local adapter API. Revalidate device roles, pins and operator profiles on every read."""
    root = Path(root)
    pins = enrolled(load_routes(root / "routes.toml"), root / "agent-pins.json")
    plans, state = read(root, pins)
    now = time.time()
    return {"version": state["version"], "grants": {
        edge: dict(**row["spec"], generation=row["id"], until=row["expires"])
        for edge, row in state["grants"].items()
        if valid(row, plans, now) and edge == row["spec"]["source"] + ">" + row["spec"]["target"]}}


def save(store, state):
    state["version"] = max(state["version"] + 1, int(store.clock()) * 1000)
    directory = store.grants / FILE.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        try:
            f.write(json.dumps(state, sort_keys=True).encode())
            f.flush()
            os.fsync(f.fileno())
            # Adapter readers use the operator-controlled group of the policy directory.
            os.fchmod(f.fileno(), 0o640)
            os.replace(f.name, store.grants / FILE)
        finally:
            Path(f.name).unlink(missing_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    store.sync_grants()


def visible(spec):
    return {k:v for k,v in spec.items() if k != "pins"}


def handle(store, who, pins, msg, owner):
    now = int(store.clock())
    plans, state = read(store.routes.parent, pins)
    pending, active, history = state["pending"], state["grants"], state["history"]
    action = msg["action"]
    # Recent refusals must survive churn in the bounded owner history.
    blocked = {edge:until for edge,until in state.get("blocked", {}).items() if until > now}
    state["blocked"] = blocked

    def event(row, status, actor):
        spec = row["spec"]
        if status in ("rejected", "revoked"):
            blocked[spec["source"] + ">" + spec["target"]] = now + 1800
        history.insert(0, dict(id=row["id"], source=spec["source"], target=spec["target"],
                               sender=spec["sender"], state=status, actor=actor, at=now,
                               kind="connection", result="", scope=spec["profile"]))
        del history[50:]

    changed = False
    for table in (pending, active):
        for edge, row in list(table.items()):
            if not valid(row, plans, now):
                event(row, "expired" if row["expires"] <= now else "revoked", "broker")
                del table[edge]
                changed = True
    if changed:
        save(store, state)

    if owner and action == "inbox":
        rows = []
        for table, status in ((pending, "pending"), (active, "approved")):
            for edge, row in table.items():
                spec = row["spec"]
                rows.append(dict(id=row["id"], kind="connection", state=status, expires=row["expires"],
                                 source=spec["source"], target=spec["target"], scope=spec["profile"],
                                 permissions=visible(spec), hours=row["hours"], by=row["by"],
                                 replaces=status == "pending" and edge in active, result=""))
        options = [{k:p[k] for k in ("profile","source","target","max_hours")} for p in plans.values()]
        return dict(jobs=rows, profiles=options, history=history[:20])

    if action == "connect":
        if set(msg) != {"action", "profile", "hours"} or not isinstance(msg["profile"], str):
            raise Refused(400, "Choose a configured communication profile")
        spec = plans.get(msg["profile"])
        if not spec or (not owner and who != spec["sender"]):
            raise Refused(403, "Outbound profile unavailable")
        hours = msg["hours"]
        if type(hours) is not int or hours not in HOURS or hours > spec["max_hours"]:
            raise Refused(400, "Invalid duration")
        edge = spec["source"] + ">" + spec["target"]
        if edge in pending:
            raise Refused(409, "Already awaiting review")
        if not owner and edge in blocked:
            raise Refused(403, "Connection refused")
        if len(pending) >= 16 or (not owner and sum(r["by"] == who for r in pending.values()) >= 8):
            raise Refused(429, "Too many waiting connections")
        row = dict(id="c-" + secrets.token_hex(16), spec=spec, by=who, hours=hours, expires=now+1800)
        pending[edge] = row
        event(row, "pending", who)
        save(store, state)
        return dict(id=row["id"], state="pending", expires=row["expires"])

    rid = msg["id"]
    for table in (pending, active):
        for edge, row in list(table.items()):
            if row["id"] != rid:
                continue
            if not owner:
                spec = row["spec"]
                if action != "status" or spec["sender"] != who:
                    break
                return dict(id=rid, state="pending" if table is pending else "approved", expires=row["expires"])
            if table is pending and action in ("approve", "reject"):
                del pending[edge]
                status = "rejected"
                if action == "approve":
                    if edge in active:
                        event(active[edge], "superseded", who)
                    row["expires"] = now + row["hours"] * 3600
                    active[edge] = row
                    status = "approved"
            elif table is active and action == "revoke":
                del active[edge]
                if edge in pending:
                    event(pending.pop(edge), "revoked", who)
                status = "revoked"
            else:
                raise Refused(409, "Request changed")
            event(row, status, who)
            save(store, state)
            return dict(id=rid, state=status)
    if action == "status" and not owner:
        for h in history:
            if h["id"] == rid and h["sender"] == who and h["state"] not in ("pending","approved"):
                return dict(id=rid, state=h["state"])
    raise Refused(404, "Unknown connection")
