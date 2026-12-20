"""Authenticated machine requests on the existing Requests page."""
import hmac
from html import escape

from .connections import ENROLLMENT_ERROR, timestamp

from .ssh_jobs import executable

LABELS = {"ssh":"LAN SSH command", "connection":"Communication", "github":"GitHub access", "health":"Machine health", "command":"Diagnostic command", "automation":"Scheduled check",
          "transfer":"File transfer", "service":"Service status", "resource":"Cooperative reservation"}


def token(ctx, session, rid, action):
    return hmac.digest(ctx["page_token"].encode(), f"job/{session}/{rid}/{action}".encode(), "sha256").hex()


def decide(handler, who):
    ctx = handler.server.ctx
    form = handler.body(who,"jobs","application/x-www-form-urlencoded",512)
    if form is None:
        return
    rid, action = form.get("id",""), form.get("action","")
    if action not in ("approve","reject","revoke") or not hmac.compare_digest(
            token(ctx,handler.console_session,rid,action).encode(),form.get("token","").encode()):
        return handler.deny(who,"jobs",403,"Reload requests before deciding")
    result = handler.approval_call(who,op="owner-jobs",session=handler.console_session,body=dict(action=action,id=rid))
    if result is not None:
        message = {
            "approve": "Request approved. The requesting machine can now use this permission.",
            "reject": "Request rejected. No new access was granted.",
            "revoke": "Access revoked. Work already in progress may still finish.",
        }[action]
        handler.redirect(who, "jobs", message, action)


def github_details(scope, pending):
    """Describe the immutable approval scope without interpreting it as markup."""
    _route, repo, operation, *args = scope.split(" · ")
    args.pop()  # policy fingerprint, shown in full under route details
    fields = [("Repository", repo)]
    once = operation != "github-contribute"
    if once:
        fields.append(("Commit", args.pop()))
    if operation.startswith("github-rerun "):
        heading = "Rerun failed jobs and their dependents"
        fields.append(("Workflow run", " · ".join(args).removesuffix(" once")))
        impact = "Verify the failed attempt and commit on GitHub. Reruns can trigger deployments and use Actions minutes."
    elif operation == "github-contribute":
        heading = "Allow contributions for one hour"
        impact = "Any process on this machine can create agent branches, open pull requests and comment on issues and pull requests."
    elif operation.startswith("github-merge "):
        heading = "Merge " + operation.removeprefix("github-merge ").removesuffix(" once")
        impact = "Check the target branch and reviews on GitHub before approving."
    elif operation.startswith("github-release "):
        heading = "Publish " + operation.removeprefix("github-release ").removesuffix(" once")
        impact = "Verify the tag and commit on GitHub before approving."
    else:
        raise ValueError("Unknown GitHub scope")
    facts = "".join(f'<div><dt>{name}</dt><dd><code>{escape(value)}</code></dd></div>'
                    for name, value in fields)
    if not pending and once:
        impact = "Approved for one use. The requesting machine still needs to run the command."
    detail = (f'<p><strong>{escape(heading)}</strong></p><dl class="spec">{facts}</dl>'
              f'<p class="flag">{impact}</p><details><summary>Route and policy details</summary>'
              f'<code>{escape(scope)}</code></details>')
    return detail, once


def communication_details(row):
    spec = row["permissions"]
    def machine(key):
        name = spec[key]
        return "trusted service" if name == "@service" else escape(name)
    text = (f'<p><strong>Communication · {escape(spec["profile"])}</strong></p>'
            f'<p>Requested by {escape(row["by"])} · {machine("sender")} → {machine("receiver")}</p>')
    if spec["purposes"]:
        labels = {"work":"delegate tasks", "information":"share information", "conversation":"conversation"}
        reply = "brief replies" if spec["replies"] == "brief" else "status only"
        text += f'<p>Messages · {", ".join(labels[name] for name in spec["purposes"])} · {reply}</p>'
    rights = {"history":"read history", "model":"use model", "chat":"chat",
              "notify":"send notices", "remind":"schedule reminders"}
    if spec["rights"]:
        text += '<p>Permissions · ' + ", ".join(rights[name] for name in spec["rights"]) + '</p>'
    if spec["destinations"]:
        text += '<p>Notify · ' + escape(", ".join(spec["destinations"])) + '</p>'
    if row["replaces"]:
        text += '<p>Approval replaces this direction’s active grant. Previously queued work loses access.</p>'
    return text


def render(ctx, session, data, *, approvals="", credentials=""):
    prefix = escape(ctx["prefix"])

    def button(rid, action, label, subject):
        style = "submit" if action == "approve" else "danger"
        return (f'<form method="post" action="{prefix}/jobs">'
                f'<input type="hidden" name="token" value="{token(ctx,session,rid,action)}">'
                f'<input type="hidden" name="id" value="{rid}">'
                f'<input type="hidden" name="action" value="{action}">'
                f'<button class="{style}" type="submit" aria-label="{label} · {subject}">{label}</button></form>')

    waiting, active = [], []
    for row in data["jobs"]:
        rid, kind = row["id"], row["kind"]
        pending = row["state"] == "pending"
        destination = "GitHub" if kind == "github" else row["target"].upper()
        direction = escape(row["source"].upper() + " → " + destination)
        once = kind not in ("automation", "resource")
        if kind == "connection":
            detail = communication_details(row)
        elif kind == "github":
            detail, once = github_details(row["scope"], pending)
        else:
            scope = escape(row["scope"])
            if kind == "ssh":
                command, _, worker = row["scope"].partition(" via ")
                scope = (f'{escape(command)} via {escape(worker)}<br><code>{escape(executable(command))}</code>'
                         '<br>Returns success or failure only.')
            if kind == "transfer":
                scope = f'{row["size"]} bytes · SHA-256 <code>{scope}</code>'
            if row["interval"]:
                scope += f' every {row["interval"]//60} minutes'
            detail = f'<p><strong>{LABELS[kind]}</strong>{" · " + scope if scope else ""}</p>'
        subject = direction + " · " + LABELS[kind] + " · " + rid[:8]
        deadline = timestamp(row["expires"])
        if pending:
            timing = ("One use within an hour of approval." if once else "Access lasts up to one hour.")
            timing += " Review by " + deadline
            label = "Approve once" if once else "Approve for 1 hour"
            if kind == "connection":
                duration = str(row["hours"]) + (" hour" if row["hours"] == 1 else " hours")
                label = "Approve for " + duration
                timing = "Review by " + deadline
            actions = button(rid, "approve", label, subject) + button(rid, "reject", "Reject", subject)
        else:
            timing = "Expires " + deadline
            actions = ('<details><summary>Revoke access</summary>'
                       '<p>This stops future use. Work in progress may still finish.</p>'
                       + button(rid, "revoke", "Confirm revocation", subject) + '</details>')
        state = {"pending":"Needs review", "approved":"Approved", "ready":"Ready to collect",
                 "running":"In progress", "reserved":"Reserved"}[row["state"]]
        result = f'<p>Last result · {escape(row["result"])}</p>' if row["result"] else ""
        card = (f'<li class="job" id="job-{rid}"><div class="head"><b>{direction}</b><small>{state}</small></div>'
                f'{detail}{result}<small>{timing}</small><div class="job-actions">{actions}</div></li>')
        (waiting if pending else active).append(card)

    # Keep every pending decision above existing permissions and the audit trail.
    groups = []
    if waiting:
        groups.append(("machines", "Machine requests", f'<h2>Machine requests · {len(waiting)}</h2><ul>{"".join(waiting)}</ul>'))
    if approvals:
        groups.append(("approvals", "Approvals", approvals))
    if credentials:
        groups.append(("credentials", "Credentials", credentials))
    if active:
        groups.append(("active", "Active access", f'<h2>Active access · {len(active)}</h2><ul>{"".join(active)}</ul>'))
    html = ENROLLMENT_ERROR if data.get("enrollment_error") else ""
    if data.get("communication_error"):
        html += '<p role="alert">Communication permissions unavailable. Check communications.toml and policy storage.</p>'
    if len(groups) > 1:
        links = "".join(f'<a href="#{key}">{label}</a>' for key, label, _ in groups)
        html += f'<nav class="request-links" aria-label="Jump to section">{links}</nav>'
    html += "".join(f'<div id="{key}">{body}</div>' for key, _, body in groups)
    if data["history"]:
        html += '<details class="history"><summary>Recent machine activity</summary><ul>'
        for row in data["history"]:
            github = row["kind"] == "github"
            state = "Permission used" if github and row["state"] == "completed" else row["state"].capitalize()
            destination = "GitHub" if github else row["target"].upper()
            detail = " · ".join(filter(None, (LABELS[row["kind"]], state, row["result"])))
            scope = f'<details><summary>Request details</summary><code>{escape(row["scope"])}</code></details>' if row["scope"] else ""
            html += (f'<li><b>{escape(row["source"].upper())} → {escape(destination)}</b>'
                     f'<p>{escape(detail)}</p><small>{timestamp(row["at"])} · {escape(row["actor"])}'
                     f' · {row["id"][:8]}</small>{scope}</li>')
        html += '</ul></details>'
    return html
