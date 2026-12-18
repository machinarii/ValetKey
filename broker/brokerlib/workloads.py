"""Optional front-door policy. The serialized approval worker owns grants and audit state."""
import hashlib
import json
import re
import tomllib

from .approvals import Refused
from . import minted, sigv4

VERBS = {"GET", "HEAD", "POST", "PATCH", "PUT", "DELETE"}


def require(ok):
    if not ok:
        raise Refused(403, "Check workload policy and refresh access")


def names(values):
    return isinstance(values, list) and values and all(isinstance(x, str) for x in values)


def policy(store):
    with (store.routes.parent / "workloads.toml").open("rb") as f:
        cfg = tomllib.load(f)
    routes, entry = store.policy()
    api = {r.org + "/" + r.name: r for r in routes.api.values()}
    pins = cfg["passthrough"].copy()
    require(set(cfg) == {"agents", "bundles", "passthrough"} and set(entry.owner_nodes) <= pins.keys())
    bundles = cfg["bundles"]
    for name, b in bundles.items():
        require(re.fullmatch("[a-z][a-z0-9-]{0,47}", name) and set(b) == {"routes", "methods"}
                and names(b["methods"]) and set(b["methods"]) <= VERBS and names(b["routes"]))
        for key in b["routes"]:
            r = api.get(key)
            require(r and r.name not in {"value", "backups", "check", "names", "refresh"}
                    and r.name not in routes.projects and set(b["methods"]) <= set(r.methods))
    grants = {}
    for name, agent in cfg["agents"].items():
        node = agent["node"]
        require(re.fullmatch("[a-z][a-z0-9-]{0,47}", name) and node in routes.agent_nodes
                and node not in pins and set(agent) == {"node", "stable", "bundles"}
                and names(agent["bundles"]) and set(agent["bundles"]) <= bundles.keys())
        pins[node] = agent["stable"]
        for bundle in agent["bundles"]:
            b = bundles[bundle]
            scope = [api[key].policy_fields() for key in b["routes"]]
            require(all(node in r["nodes"] for r in scope))
            binding = json.dumps([agent, b, scope], sort_keys=True).encode()
            grants[name, bundle] = hashlib.sha256(binding).hexdigest()
    require(all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", node) for node in pins))
    require(len(set(pins.values())) == len(pins) and all(
        re.fullmatch(r"[a-zA-Z0-9_-]{5,100}", pin) for pin in pins.values()))
    return cfg, api, grants, pins


def handle(store, who, stable, body, *, owner=False):
    cfg, api, grants, pins = policy(store)
    db, now = store.db, int(store.clock())
    db.executescript("""
        CREATE TABLE IF NOT EXISTS workload(name TEXT PRIMARY KEY,bundle TEXT,binding TEXT,expires INTEGER);
        CREATE TABLE IF NOT EXISTS access_event(at INTEGER,actor TEXT,agent TEXT,event TEXT,detail TEXT);
        CREATE TABLE IF NOT EXISTS route_activity(binding TEXT PRIMARY KEY,first_seen INTEGER,last_seen INTEGER);
    """)

    db.execute("BEGIN IMMEDIATE")
    try:
        result = decide(db, now, cfg, api, grants, pins, who, stable, body, owner)
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise


def lifecycle(r):
    if r.oauth:
        return "OAuth session"
    if minted.scope(r.auth) or sigv4.role(r.auth):
        return "Dynamic" + (" · Infisical" if r.infisical_report else "")
    return "Infisical" if r.infisical_report else "Vaultwarden"


def decide(db, now, cfg, api, grants, pins, who, stable, body, owner):
    def log(agent, event, detail, actor=who):
        db.execute("INSERT INTO access_event VALUES(?,?,?,?,?)", (now, actor, agent, event, detail))
        db.execute("DELETE FROM access_event WHERE rowid <= last_insert_rowid()-10000")

    inventory = {key: r.workload_binding("inventory") for key, r in api.items()}
    db.executemany("INSERT OR IGNORE INTO route_activity VALUES(?,?,NULL)",
                   ((binding, now) for binding in inventory.values()))
    active = {}
    for name, bundle, binding, expires in db.execute("SELECT * FROM workload").fetchall():
        if now >= expires or binding != grants.get((name, bundle)):
            db.execute("DELETE FROM workload WHERE name=?", (name,))
            log(name, "expired" if now >= expires else "policy changed", bundle, "broker")
        else:
            active[name] = dict(bundle=bundle, expires=expires)
    if not owner:
        if not stable or pins.get(who) != stable:
            log("-", "identity denied", "-", "unknown")
            return False
        key, method = body["route"], body["method"]
        name = next((n for n, a in cfg["agents"].items() if a["node"] == who), None)
        if name is None:
            if key not in api:
                return "pass"
            allowed = api[key].allows(who, now) and method in api[key].methods
        else:
            b = cfg["bundles"].get(active.get(name, {}).get("bundle"))
            allowed = bool(b and key in b["routes"] and method in b["methods"] and api[key].allows(who, now))
        detail = (method if method in VERBS else "-") + " " + (key if key in api else "-")
        log(name or "-", "admitted" if allowed else "denied", detail)
        if allowed and key in api:
            db.execute("UPDATE route_activity SET last_seen=? WHERE binding=?", (now, inventory[key]))
        if not allowed:
            return False
        return api[key].workload_binding(who) if name else "pass"

    require(stable and pins.get(who) == stable and who in cfg["passthrough"])
    action = body.get("action")
    if action == "start":
        name, bundle, ttl = body["name"], body["bundle"], body["ttl"]
        require(ttl in ("900", "3600") and name not in active and (name, bundle) in grants
                and grants[name, bundle] == body["binding"])
        db.execute("INSERT INTO workload VALUES(?,?,?,?)", (name, bundle, grants[name, bundle], now+int(ttl)))
        log(name, "started", bundle + " " + ttl + "s")
        return {}
    if action == "revoke":
        name = body["name"]
        require(name in active and str(active[name]["expires"]) == body["expires"])
        db.execute("DELETE FROM workload WHERE name=?", (name,))
        log(name, "revoked", active[name]["bundle"])
        return {}
    require(action == "view")
    seen = {k: db.execute("SELECT first_seen,last_seen FROM route_activity WHERE binding=?", (v,)).fetchone()
            for k, v in inventory.items()}
    return dict(agents={name: dict(node=a["node"], active=active.get(name),
                                  options={b: grants[name, b] for b in a["bundles"]})
                        for name, a in cfg["agents"].items()}, bundles=cfg["bundles"],
                routes=[dict(route=k, item=r.item, source=lifecycle(r), last=seen[k][1],
                             stale=(seen[k][1] or seen[k][0]) <= now-30*86400,
                             expiry=r.until.get("*")) for k, r in sorted(api.items())],
                history=[dict(row) for row in db.execute("SELECT * FROM access_event ORDER BY rowid DESC LIMIT 60")])
