"""GitHub Actions snapshots. No raw messages, job names, URLs or logs leave the broker."""
import json
import re

FAILURES = {"failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale"}
CONCLUSIONS = FAILURES | {"success", "skipped", "neutral"}
STATES = {"queued", "in_progress", "completed", "requested", "waiting", "pending"}


def positive(n):
    if type(n) is not int or not 0 < n < 10**18:
        raise ValueError
    return n


def sha(value):
    if not re.fullmatch("[0-9a-f]{40}", value):
        raise ValueError
    return value


def items(doc, key):
    rows = doc[key]
    # Never report green on the strength of an incomplete page.
    if (not isinstance(rows, list) or type(doc["total_count"]) is not int
            or doc["total_count"] != len(rows) or len(rows) > 100):
        raise ValueError
    return rows


def failures(jobs):
    result = []
    for job in jobs:
        if job.get("conclusion") in FAILURES:
            steps = [positive(step["number"]) for step in job.get("steps", [])
                     if step.get("conclusion") in FAILURES]
            result.append(dict(id=positive(job["id"]), conclusion=job["conclusion"], steps=steps))
    return result


def run_info(row):
    status, conclusion = row["status"], row["conclusion"]
    if (status not in STATES or (conclusion is not None and conclusion not in CONCLUSIONS)
            or (status != "completed" and conclusion is not None)):
        raise ValueError
    return dict(id=positive(row["id"]), attempt=positive(row["run_attempt"]),
                workflow_id=positive(row["workflow_id"]), head_sha=sha(row["head_sha"]),
                status=status, conclusion=conclusion)


def read(conn, base, path, headers):
    conn.request("GET", base + path, headers=headers)
    reply = conn.getresponse()
    if reply.status != 200:
        raise ValueError
    raw = reply.read(2097153)
    if len(raw) > 2097152:
        raise ValueError
    return json.loads(raw)


def snapshot(conn, base, data, headers):
    number = data["number"]
    if data["op"] == "pr checks":
        def head():
            pr = read(conn, base, f"/pulls/{number}", headers("pull_requests"))
            if positive(pr["number"]) != number or pr["state"] not in ("open", "closed"):
                raise ValueError
            return pr["state"], sha(pr["head"]["sha"])

        state, commit = head()
        if state == "closed":
            return dict(state="closed", head_sha=commit, runs=[])
        doc = read(conn, base, f"/actions/runs?head_sha={commit}&per_page=100", headers("actions"))
        runs = [run_info(row) for row in items(doc, "workflow_runs")]
        if any(r["head_sha"] != commit for r in runs) or len({r["id"] for r in runs}) != len(runs):
            raise ValueError
        if head() != (state, commit):
            return dict(state="changed", runs=[])
    else:
        run = run_info(read(conn, base, f"/actions/runs/{number}", headers("actions")))
        if run["id"] != number:
            raise ValueError
        runs, commit = [run], run["head_sha"]
        if run["conclusion"] in FAILURES:
            path = f"/actions/runs/{number}/attempts/{run['attempt']}/jobs?per_page=100"
            run["failed_jobs"] = failures(items(read(conn, base, path, headers("actions")), "jobs"))

    if any(r["conclusion"] in FAILURES for r in runs):
        state = "failed"
    elif not runs or any(r["status"] != "completed" or not r["conclusion"] for r in runs):
        state = "pending"
    elif any(r["conclusion"] == "success" for r in runs):
        state = "passed"
    else:
        state = "skipped"
    return dict(state=state, head_sha=commit, runs=sorted(runs, key=lambda r: r["id"]))


def matches_failure(conn, base, data, headers):
    run = run_info(read(conn, base, f"/actions/runs/{data['number']}", headers))
    return (run["id"] == data["number"] and run["attempt"] == data["attempt"]
            and run["head_sha"] == data["sha"] and run["status"] == "completed"
            and run["conclusion"] in ("failure", "timed_out"))
