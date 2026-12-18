"""Fixed GitHub operations. Neither a reverse proxy nor a credential helper."""
from contextlib import closing
import http.client
import json
import re

from . import github_ci

# Bundle, GitHub App permission, required arguments.
OPS = {
    "repo view": ("read", "metadata", ""),
    "pr list": ("read", "pull_requests", ""),
    "pr view": ("read", "pull_requests", "number"),
    "issue list": ("read", "issues", ""),
    "issue view": ("read", "issues", "number"),
    "pr checks": ("ci", "actions", "number"),
    "run checks": ("ci", "actions", "number"),
    "run rerun": ("rerun", "actions", "number sha attempt"),
    "run list": ("ci", "actions", ""),
    "run view": ("ci", "actions", "number"),
    "run failed": ("ci", "actions", "number"),
    "branch create": ("contribute", "contents", "branch sha"),
    "pr create": ("contribute", "pull_requests", "branch base title body"),
    "pr comment": ("contribute", "pull_requests", "number body"),
    "issue comment": ("contribute", "issues", "number body"),
    "pr merge": ("merge", "contents", "number sha"),
    "release create": ("release", "contents", "tag sha"),
}
BUNDLES = {"github-" + spec[0] for spec in OPS.values()}
PATTERNS = {"branch": r"agent/[A-Za-z0-9][A-Za-z0-9_-]{0,79}",
            "base": r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", "sha": r"[0-9a-f]{40}",
            "tag": r"v[0-9]+(?:\.[0-9]+){2}(?:-[A-Za-z0-9-]+)?"}


def plan(route, data):
    if not isinstance(data, dict) or data.get("repo") != route.github_repo:
        raise ValueError
    op = data["op"]
    bundle, permission, args = OPS[op]
    if "github-" + bundle not in route.github_bundles or set(data) != {"op", "repo", *args.split()}:
        raise ValueError
    if op == "pr checks" and "github-read" not in route.github_bundles:
        raise ValueError
    if op == "run rerun" and "github-ci" not in route.github_bundles:
        raise ValueError
    for key in args.split():
        v = data[key]
        if key in ("number", "attempt"):
            github_ci.positive(v)
        elif key in PATTERNS:
            if not re.fullmatch(PATTERNS[key], v):
                raise ValueError
        elif (not isinstance(v, str) or len(v) > (200 if key == "title" else 4000)
              or (not v.strip() and not (key == "body" and op == "pr create"))
              or any(not c.isprintable() and not (key == "body" and c == "\n") for c in v)):
            raise ValueError
    return bundle, permission


def operation(d):
    op, n = d["op"], d.get("number")
    if op == "run rerun":
        return "POST", f"/actions/runs/{n}/rerun-failed-jobs", {"enable_debug_logging": False}
    if op == "branch create":
        return "POST", "/git/refs", {"ref": "refs/heads/" + d["branch"], "sha": d["sha"]}
    if op == "pr create":
        return "POST", "/pulls", dict(head=d["branch"], base=d["base"], title=d["title"], body=d["body"])
    if op.endswith(" comment"):
        return "POST", f"/issues/{n}/comments", {"body": d["body"]}
    if op == "pr merge":
        return "PUT", f"/pulls/{n}/merge", {"sha": d["sha"]}
    if op == "release create":
        return "POST", "/releases", {"tag_name": d["tag"], "target_commitish": d["sha"]}
    path = {"repo view": "", "pr list": "/pulls", "pr view": f"/pulls/{n}",
            "issue list": "/issues", "issue view": f"/issues/{n}",
            "run list": "/actions/runs", "run view": f"/actions/runs/{n}",
            "run failed": f"/actions/runs/{n}/jobs?filter=latest"}[op]
    return "GET", path, None


def project(op, result):
    if op == "run failed":
        return github_ci.failures(result["jobs"])
    if op == "run list":
        result = result["workflow_runs"]
    if isinstance(result, list):
        return [project(op, x) for x in result if op != "issue list" or "pull_request" not in x]
    fields = ("id", "number", "full_name", "default_branch", "title", "state", "status",
              "conclusion", "head_sha", "merged", "sha", "tag_name", "ref")
    out = {k: result[k] for k in fields if type(result.get(k)) in (str, int, bool)}
    if op.startswith("pr ") and "head" in result:
        out["head_sha"] = result["head"]["sha"]
    return out


def serve(handler, who, route, rest, query, body, connect, authorize):
    ctx = handler.server.ctx
    try:
        if rest != "/github" or query or len(body) > 16384:
            raise ValueError
        data = json.loads(body)
        bundle, permission = plan(route, data)
        op = data["op"]
    except (KeyError, ValueError, TypeError, RecursionError):
        return handler.deny(who, route.name, 403, "GitHub operation denied")
    try:
        base = "/repos/" + route.github_repo
        secrets = []

        def headers_for(permission, access="read"):
            scope = {"repositories": [route.github_repo.split("/")[1]],
                     "permissions": {permission: access}}
            key = ctx["cache"].peek(route.item)
            token = ctx["minted"].token(route.name, route.auth, key, github=scope)
            secrets.extend((token, key))
            return {"Authorization": "Bearer " + token, "User-Agent": "valetkey-broker",
                    "Accept": "application/vnd.github+json", "Content-Type": "application/json"}

        if op in ("pr checks", "run checks"):
            with closing(connect(ctx, route, timeout=15)) as conn:
                result = github_ci.snapshot(conn, base, data, headers_for)
        else:
            method, path, payload = operation(data)
            if method != "GET":
                decision = authorize(data, bundle)
                if decision["state"] == "pending":
                    handler.audit(who, route.name, 202, op)
                    return handler.send_json(202, decision)
                if decision["state"] != "authorized":
                    return handler.deny(who, route.name, 403, "GitHub approval required or refused")
            headers = headers_for(permission, "read" if method == "GET" else "write")
            with closing(connect(ctx, route, timeout=15)) as conn:
                if op == "run rerun" and not github_ci.matches_failure(conn, base, data, headers):
                    return handler.deny(who, route.name, 409, "Run or attempt changed or not failed", op)
                if data["op"] == "release create":
                    # GitHub ignores target_commitish when the tag already exists.
                    # Require a protected lightweight tag at the approved commit.
                    conn.request("GET", "/repos/" + route.github_repo + "/git/ref/tags/" + data["tag"],
                                 headers=headers)
                    ref = conn.getresponse()
                    if ref.status != 200:
                        return handler.deny(who, route.name, 409, "Release requires an existing tag")
                    obj = json.loads(ref.read(65536))["object"]
                    if obj["type"] != "commit" or obj["sha"] != data["sha"]:
                        return handler.deny(who, route.name, 409, "Release tag does not match approval")
                conn.request(method, base + path,
                             json.dumps(payload).encode() if payload else None, headers)
                resp = conn.getresponse()
                if resp.status not in (200, 201):
                    return handler.deny(who, route.name, 502, f"GitHub returned HTTP {resp.status}", data["op"])
                if op == "run rerun":
                    if resp.status != 201:
                        raise ValueError
                    result = dict(state="requested", run=data["number"], previous_attempt=data["attempt"])
                else:
                    raw = resp.read(2097153)
                    if len(raw) > 2097152:
                        raise ValueError
                    result = project(op, json.loads(raw))
                    if op == "pr merge" and result.get("merged") is not True:
                        raise ValueError
        rendered = json.dumps(result)
        if any(json.dumps(secret)[1:-1] in rendered for secret in secrets if secret):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, http.client.HTTPException):
        return handler.deny(who, route.name, 502, "GitHub operation unavailable", data["op"])
    handler.audit(who, route.name, 200, data["op"])
    return handler.send_json(200, result)
