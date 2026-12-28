"""Serialized approval-worker jobs. No shell, paths, output streams or persistent file bodies."""
import base64
import hashlib
import json
import re
import secrets
from pathlib import Path

from .approvals import Refused
from . import ssh_jobs

PINS = Path("/etc/valetkey-broker/agent-pins.json")


def unique_pins(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate machine")
    return result


def enrolled(routes, path=None):
    try:
        pins = json.loads((path or PINS).read_text(encoding="utf-8"), object_pairs_hook=unique_pins)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise Refused(503, "Check agent-pins.json on the broker") from None
    if (not isinstance(pins, dict) or
            not all(isinstance(pin, str) and re.fullmatch(r"n[A-Za-z0-9]+CNTRL", pin) for pin in pins.values())
            or len(set(pins.values())) != len(pins)):
        raise Refused(503, "Check agent-pins.json on the broker")
    return {name: pin for name, pin in pins.items() if name in routes.agent_nodes}


LIVE = ("pending", "approved", "ready", "running", "reserved")
CHECKS = ("health", "disk-check", "clock-sync")
RESULTS = {
    "health": ("online", "busy"), "service": ("active", "inactive", "unknown"),
    "disk-check": ("low", "ok"), "clock-sync": ("synced", "unsynced"),
    "transfer": ("received",), "resource": ("reserved",)
}


def check(condition, reason="Invalid request", status=400):
    if not condition:
        raise Refused(status, reason)


def change(store, row, state, actor, *, result="", due=0, expires=None):
    db = store.db
    now = int(store.clock())
    db.execute("UPDATE machine_job SET state=?,result=?,due=?,expires=coalesce(?,expires) WHERE id=?",
               (state, result, due, expires, row["id"]))
    db.execute("INSERT INTO machine_event VALUES(?,?,?,?,?)", (row["id"], now, actor, state, result))
    if state != "ready":
        store.transfers.pop(row["id"], None)


def public(row):
    return {key:row[key] for key in ("id","source","target","kind","scope","size","interval","state","result","expires")}


def create(store, who, pins, body, now, *, github=False, profiles=None, prepare_ssh=False):
    target, kind, scope = body["target"], body["kind"], body.get("scope","")
    check(isinstance(target,str))
    if kind == "ssh":
        profile = (profiles or {}).get(target)
        check(profile and profile.allows(who, scope), "SSH destination or command unavailable", 403)
        scope = profile.scope(scope)
        destination_pin = profile.binding
    else:
        check(target in pins and (target != who or github), "Choose another enrolled agent")
        destination_pin = pins[target]
    size, interval = body.get("size",0), body.get("interval",0)
    check(type(size) is int and type(interval) is int and isinstance(scope,str))
    check(set(body) <= {"action","kind","target","scope","size","interval"})
    check(kind == "transfer" or size == 0)
    check(kind == "automation" or interval == 0)
    if github:
        check(kind == "github" and target == who)
    elif kind == "transfer":
        check(0 < size <= 24576 and re.fullmatch("[a-f0-9]{64}",scope))
    elif kind == "service":
        check(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}\.service",scope))
    elif kind == "command":
        check(scope in CHECKS[1:])
    elif kind == "automation":
        check(scope in CHECKS and interval in (300,900,1800))
    elif kind == "resource":
        check(scope in ("cpu","gpu"))
    elif kind != "ssh":
        check(kind == "health" and not scope)
    db = store.db
    recent = db.execute("SELECT count(*) FROM machine_event WHERE actor=? AND state='pending' AND at>?",
                        (who,now-3600)).fetchone()[0]
    check(recent < 30, "Hourly machine request limit reached",429)
    refused = db.execute("""SELECT 1 FROM machine_job WHERE state='rejected' AND expires>?
                            AND source=? AND target=? AND kind=? AND scope=?""",(now,who,target,kind,scope)).fetchone()
    check(not refused,"Owner rejected this request",403)
    live = db.execute("SELECT * FROM machine_job WHERE state IN (?,?,?,?,?)",LIVE).fetchall()
    check(len(live)<40 and sum(r["source"]==who for r in live)<8, "Request limit reached",429)
    check(not any((r["source"],r["target"],r["kind"],r["scope"]) == (who,target,kind,scope)
                  for r in live), "Already requested",409)
    if prepare_ssh:
        # Internal RPC only. Check denials and quotas before consulting inventory.
        return dict(org=profile.route.split("/")[0], item=profile.item, binding=profile.binding, worker=profile.worker)
    rid = secrets.token_hex(16)
    db.execute("INSERT INTO machine_job VALUES(?,?,?,?,?,?,?,?,?,'pending','',?,0,NULL)",
               (rid, who, pins[who], target, destination_pin, kind, scope, size, interval, now+1800))
    db.execute("INSERT INTO machine_event VALUES(?,?,?,?,?)",(rid,now,who,"pending",""))
    return dict(id=rid,state="pending",expires=now+1800)


def inbox(store, now):
    db = store.db
    rows = db.execute("SELECT * FROM machine_job WHERE state IN (?,?,?,?,?) ORDER BY state!='pending',rowid",LIVE)
    history = db.execute("""SELECT e.id,e.at,e.actor,e.state,e.result,j.source,j.target,j.kind,j.scope
        FROM machine_event e JOIN machine_job j ON j.id=e.id ORDER BY e.rowid DESC LIMIT 50""")
    return dict(jobs=[public(r) for r in rows], history=[dict(r) for r in history],
                now=now)


def github_decision(store, routes, who, pins, body, now):
    route = routes.api.get(body["route"])
    bundle = body["bundle"]
    check(route and route.github_repo and route.allows(who, now)
          and route.workload_binding(who) == body["binding"]
          and bundle in ("contribute", "merge", "release", "rerun")
          and "github-" + bundle in route.github_bundles, "GitHub policy changed", 403)
    scope = f"{route.name} · {route.github_repo} · github-{bundle}"
    if bundle != "contribute":
        check(re.fullmatch("[a-f0-9]{40}", body["sha"]))
        if bundle == "rerun":
            check("github-ci" in route.github_bundles)
            check(all(type(body[k]) is int and 0 < body[k] < 10**18 for k in ("number", "attempt")))
            scope += f' failed jobs and dependents · run {body["number"]} · attempt {body["attempt"]}'
        elif bundle == "merge":
            check(type(body["number"]) is int and body["number"] > 0)
            scope += f' PR #{body["number"]}'
        else:
            check(re.fullmatch(r"v[0-9]+(?:\.[0-9]+){2}(?:-[A-Za-z0-9-]+)?", body["tag"]))
            scope += " " + body["tag"]
        scope += " once · " + body["sha"]
    scope += " · " + body["binding"]
    row = store.db.execute("""SELECT * FROM machine_job WHERE source=? AND kind='github'
        AND scope=? AND state IN ('pending','approved')""", (who, scope)).fetchone()
    if not row:
        return create(store, who, pins, dict(target=who, kind="github", scope=scope), now, github=True)
    if row["state"] == "pending":
        return dict(id=row["id"], state="pending", expires=row["expires"])
    # Commit before dispatch. A network failure must never replay a single-use grant.
    change(store, row, "approved" if bundle == "contribute" else "completed", who, result="authorized")
    return {"state": "authorized"}


def handle(store, who, stable, body, *, owner=False, github=False, prepare_ssh=False, ssh_binding=None, generator=False):
    routes, config = store.policy()
    now = int(store.clock())
    check(isinstance(body,dict))
    action = "github" if github else body["action"]
    try:
        pins = enrolled(routes)
    except Refused:
        # An enrollment typo must not disable unrelated requests or silently revoke jobs.
        if owner and action == "inbox" and who in config.owner_nodes:
            return dict(jobs=[], history=[], now=now, enrollment_error=True)
        raise
    profiles = ssh_jobs.profiles(store, routes, config.owner_nodes, pins)
    if generator:
        profile = profiles.get(body["target"])
        check(action == "ssh-generate" and profile and profile.auth == "key"
              and profile.worker == who and profile.stable == stable
              and profile.binding == body["binding"] and profile.route == body["route"]
              and profile.fingerprint == body["fingerprint"], "SSH generator not approved", 403)
        return {"verified": True}
    if prepare_ssh or ssh_binding is not None:
        check(action == "request" and body.get("kind") == "ssh")
        if ssh_binding is not None:
            profile = profiles.get(body["target"])
            check(profile and profile.binding == ssh_binding, "SSH profile changed", 409)
    worker = None
    if owner:
        check(who in config.owner_nodes and action in ("inbox","approve","reject","revoke","connect"),"Owner required",403)
    elif action in ("ssh-claim", "ssh-finish"):
        worker = ssh_jobs.worker_profile(profiles, who, stable, body)
    else:
        check(stable and pins.get(who)==stable and who not in config.owner_nodes,"Enrolled agent required",403)
        check(github or action in ("request","status","upload","claim","finish","connect"),"Agent action required",403)
    from . import communication
    errors = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)
    if action == "connect" or (action in ("approve","reject","revoke","status")
                                and isinstance(body.get("id"), str) and body["id"].startswith("c-")):
        try:
            return communication.handle(store, who, pins, body, owner)
        except errors as exc:
            raise Refused(503, "Check communication policy on the broker") from exc
    db = store.db
    if not hasattr(store,"transfers"):
        store.transfers = {}
        db.executescript("""
          CREATE TABLE IF NOT EXISTS machine_job(
            id TEXT PRIMARY KEY, source TEXT, src_pin TEXT, target TEXT, dst_pin TEXT,
            kind TEXT, scope TEXT, size INTEGER, interval INTEGER, state TEXT,
            result TEXT, expires INTEGER, due INTEGER, claim TEXT);
          CREATE INDEX IF NOT EXISTS machine_state ON machine_job(state);
          CREATE TABLE IF NOT EXISTS machine_event(id TEXT, at INTEGER, actor TEXT, state TEXT, result TEXT);
          CREATE INDEX IF NOT EXISTS machine_rate ON machine_event(actor,state,at);
        """)
    db.execute("SAVEPOINT jobs")
    try:
        for row in db.execute("SELECT * FROM machine_job WHERE state IN (?,?,?,?,?)", LIVE).fetchall():
            destination_pin = pins.get(row["target"])
            if row["kind"] == "ssh":
                profile = profiles.get(row["target"])
                destination_pin = profile.binding if profile else None
            if row["expires"] <= now:
                change(store,row,"expired","broker")
            elif pins.get(row["source"])!=row["src_pin"] or destination_pin!=row["dst_pin"]:
                change(store,row,"revoked","broker")
            elif row["state"]=="ready" and row["id"] not in store.transfers:
                change(store,row,"failed","broker")
        db.execute("RELEASE jobs")
    except Exception:
        db.execute("ROLLBACK TO jobs")
        db.execute("RELEASE jobs")
        raise
    db.execute("SAVEPOINT decision")
    try:
        if prepare_ssh:
            answer = create(store, who, pins, body, now, profiles=profiles, prepare_ssh=True)
        elif github:
            answer = github_decision(store, routes, who, pins, body, now)
        else:
            answer = decide(store, who, pins, body, now, profiles, worker)
        if action == "inbox":
            try:
                result = communication.handle(store, who, pins, body, owner)
                answer["jobs"].extend(result["jobs"])
                answer["profiles"] = result["profiles"]
                answer["history"] = sorted(answer["history"] + result["history"],
                                            key=lambda event: event["at"], reverse=True)[:50]
            except errors:
                answer["communication_error"] = True
        db.execute("RELEASE decision")
        return answer
    except Exception:
        db.execute("ROLLBACK TO decision")
        db.execute("RELEASE decision")
        raise


def claim(store, row, who):
    task = public(row)
    if row["kind"] == "transfer":
        task["data"] = store.transfers[row["id"]]
    task["claim"] = secrets.token_hex(16)
    store.db.execute("UPDATE machine_job SET claim=? WHERE id=?", (task["claim"], row["id"]))
    change(store, row, "running", who)
    return {"job":task}


def decide(store, who, pins, body, now, profiles, worker):
    db = store.db
    action = body["action"]
    if action == "inbox":
        return inbox(store,now)
    if action == "request":
        return create(store,who,pins,body,now,profiles=profiles)
    if worker:
        scope = worker.scope(body["scope"])
        if action == "ssh-claim":
            row = db.execute("""SELECT * FROM machine_job WHERE kind='ssh' AND state='approved'
                AND target=? AND scope=? AND dst_pin=? ORDER BY rowid LIMIT 1""",
                (body["target"], scope, worker.binding)).fetchone()
            if not row:
                return {"job":None}
            return claim(store, row, who)
        check(isinstance(body["id"], str))
        row = db.execute("""SELECT * FROM machine_job WHERE id=? AND kind='ssh' AND state='running'
            AND target=? AND scope=? AND dst_pin=?""", (body["id"], body["target"], scope, worker.binding)).fetchone()
        check(row and row["claim"] and row["claim"] == body["claim"], "No active SSH claim", 409)
        check(body["result"] in ("success","failed"))
        state = "completed" if body["result"] == "success" else "failed"
        change(store, row, state, who, result=body["result"])
        return {"id":row["id"], "state":state}
    if action == "claim":
        accept = body["accept"]
        check(isinstance(accept,list) and len(accept)<=32 and all(isinstance(x,str) for x in accept))
        rows = db.execute("""SELECT * FROM machine_job WHERE target=? AND kind!='ssh' AND due<=? AND
            (state='ready' OR (state='approved' AND kind NOT IN ('transfer','github'))) ORDER BY due,rowid""",(who,now))
        for row in rows:
            kind, scope = row["kind"],row["scope"]
            operation = kind if kind in ("health","transfer") else kind+":"+scope
            if operation not in accept:
                continue
            if kind=="resource" and db.execute("""SELECT 1 FROM machine_job WHERE target=? AND kind='resource'
                    AND scope=? AND state IN ('running','reserved')""",(who,scope)).fetchone():
                continue
            return claim(store, row, who)
        return {"job":None}
    rid = body["id"]
    check(isinstance(rid,str) and re.fullmatch("[a-f0-9]{32}",rid))
    row = db.execute("SELECT * FROM machine_job WHERE id=?",(rid,)).fetchone()
    check(row is not None,"Unknown request",404)
    if action in ("status","upload","finish"):
        node, pin = ("target","dst_pin") if action=="finish" else ("source","src_pin")
        check(who==row[node] and pins[who]==row[pin],"Unknown request",404)
    if action == "status":
        return public(row)
    if action in ("approve","reject","revoke"):
        check(row["state"] in (LIVE[1:] if action=="revoke" else ("pending",)), "Request changed",409)
        state = {"approve":"approved","reject":"rejected","revoke":"revoked"}[action]
        change(store,row,state,who,expires=now+3600 if action=="approve" else None)
    elif action=="upload":
        check(row["kind"]=="transfer" and row["state"]=="approved","Transfer unavailable",403)
        data = body["data"]
        check(isinstance(data,str) and len(data)<=32768)
        raw = base64.b64decode(data,validate=True)
        check(len(raw)==row["size"] and hashlib.sha256(raw).hexdigest()==row["scope"],"Artifact changed",409)
        store.transfers[rid] = data
        change(store,row,"ready",who)
    elif action=="finish":
        check(row["kind"]!="ssh" and row["state"]=="running" and row["claim"]==body.get("claim"),"No active claim",409)
        kind, result = row["kind"],body["result"]
        check(result=="failed" or result in RESULTS[row["scope"] if kind in ("command","automation") else kind])
        if kind=="automation" and result!="failed":
            change(store,row,"approved",who,result=result,due=now+row["interval"])
        else:
            state = result if result in ("failed","reserved") else "completed"
            change(store,row,state,who,result=result)
    else:
        raise Refused(400,"Invalid action")
    return {"id":rid,"state":db.execute("SELECT state FROM machine_job WHERE id=?",(rid,)).fetchone()[0]}
