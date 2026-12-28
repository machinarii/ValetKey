"""Read-only owner overview. Decisions stay on the authenticated detail pages."""
from dataclasses import dataclass
from datetime import date
from html import escape
from urllib.parse import quote

from . import console, inbox, native_sessions, routes
from .identity import peer_ip
from .requests_store import EXPIRE_AFTER, expired_items, renewals


@dataclass(frozen=True)
class Task:
    title: str
    detail: str
    href: str
    deadline: int = 0
    problem: bool = False

    def order(self, now):
        if self.problem:
            return 0, 0
        if self.deadline:
            return (1 if self.deadline <= now + 3600 else 2), self.deadline
        return 3, 0


def proposal(item):
    s, node = item["spec"], item["node"]
    if "mcp" in s:
        name, kind, node = s["mcp"], "Review MCP tools", "broker"
    elif "code" in s:
        name, kind = "ValetKey update", "Review update"
        if s["code"] == "broker":
            node = "broker"
    elif "bellhop" in s:
        name = s.get("tool") or node
        kind = {"update":"Update tool", "install":"Install tool"}.get(s["bellhop"], "Review command")
    else:
        name, kind = s.get("join") or s.get("name", "API route"), "Review API access"
    return Task(name, f"{kind} · {node}", "/approve/" + quote(item["id"], safe=""), item["expires"])


def credentials(ctx, now, errors):
    store = ctx["store"]
    pending = store.pending()
    asked = {(r.name, r.org) for r in pending}
    for r in pending:
        action = "Connect account" if r.oauth else "Replace credential" if r.replace else "Enter credential"
        yield Task(r.name, action + " · " + (r.requester or r.org),
                   "/#credential-" + quote(r.id, safe=""), r.created + EXPIRE_AFTER)
    vault = {org:ctx["entry"].vault(org) for org in routes.ORGS}
    for org, data in vault.items():
        if data is None:
            errors.append(f"Credential expiry unavailable for {org}.")
    expired = set()
    for name, org, day in expired_items(store, vault, date.fromtimestamp(now), asked):
        expired.add((name, org))
        yield Task(name, f"Credential expired {day} · {org}", "/#expired", problem=True)
    for name, org, day in renewals(vault, date.fromtimestamp(now), asked):
        yield Task(name, f"Expires {day} · {org}", "/#renewals", problem=True)
    covered = asked | expired
    for name, org, _ in store.suspects_since():
        if (name, org) not in covered:
            yield Task(name, "Service refused credential · " + org, "/#suspects", problem=True)


def session_summary(data, tasks):
    if data is None:
        return "Reports unavailable"
    now, rows = data["now"], data["rows"]
    if not rows:
        return "No machines configured"
    fresh = allowed = 0
    for row in rows:
        allowed += row.get("allowed_until", 0) > now
        if "seen" not in row or not 0 <= now - row["seen"] < native_sessions.FRESH:
            continue
        fresh += 1
        expiry = row.get("expiry", 0)
        href = "/sessions#machine-" + quote(row["node"], safe="")
        if row.get("method") == "none":
            tasks.append(Task(row["node"], "Claude signed out", href, problem=True))
        elif row.get("method") == "claude.ai" and expiry and expiry <= now + 86400:
            expired = expiry <= now
            tasks.append(Task(row["node"], "Claude login expired" if expired else "Claude login expiring",
                              href, 0 if expired else expiry, expired))
    grants = "1 launch grant" if allowed == 1 else f"{allowed} launch grants"
    return f"{fresh} of {len(rows)} reports current · {grants}"


def overview(now, tasks, proposals, jobs, sessions, errors):
    approvals = []
    if proposals is not None:
        approvals.extend(proposal(p) for p in proposals["items"])
    pending = active = 0
    history = []
    if jobs:
        for job in jobs["jobs"]:
            if job["state"] != "pending":
                active += 1
                continue
            pending += 1
            target = "GitHub" if job["kind"] == "github" else job["target"]
            label = inbox.LABELS[job["kind"]]
            if job["kind"] == "ssh":
                label += " · " + job["scope"]
            if job["kind"] == "connection":
                label += " · " + job["scope"]
            approvals.append(Task(job["source"] + " → " + target, label,
                              "/#job-" + quote(job["id"], safe=""), job["expires"]))
        if jobs.get("enrollment_error"):
            errors.append("Machine enrollment unavailable. Check agent-pins.json.")
        if jobs.get("communication_error"):
            errors.append("Communication permissions unavailable. Check the broker policy.")
        history = jobs["history"][:4]
    connections = (f"{pending} pending · {active} active" if jobs and not (
        jobs.get("enrollment_error") or jobs.get("communication_error")) else "Incomplete data")
    extra = proposals["total"] - len(proposals["items"]) if proposals else 0
    credentials_count = len(tasks)
    count = len(approvals) + extra
    decisions = "1 approval" if count == 1 else f"{count} approvals"
    entries = "1 credential" if credentials_count == 1 else f"{credentials_count} credentials"
    requests = f"{decisions} · {entries}" if proposals is not None and jobs is not None else "Incomplete data"
    reports = session_summary(sessions, tasks)
    return dict(now=now, approvals=sorted(approvals, key=lambda task:task.deadline),
                issues=sorted(tasks, key=lambda task:task.order(now)), extra=extra,
                summaries=[requests, connections, reports], history=history, errors=errors)


def serve(handler, who):
    ctx = handler.server.ctx
    errors = []

    def load(op, label, **fields):
        try:
            status, result = ctx["approval_rpc"](dict(op=op, peer=peer_ip(handler),
                session=handler.console_session, **fields), timeout=3)
        except (OSError, ValueError):
            status = 503
        if status in (401, 403):
            raise PermissionError
        if status != 200 or not isinstance(result, dict):
            errors.append(label + " unavailable.")
            return None
        return result

    try:
        proposals = load("pending", "Approvals", overview=True)
        jobs = load("owner-jobs", "Machine requests", body={"action":"inbox"})
        sessions = load("native-sessions", "Session reports")
    except PermissionError:
        return handler.deny(who, "home", 403, "Sign in again")
    now = int(ctx["clock"]())
    data = overview(now, list(credentials(ctx, now, errors)), proposals, jobs, sessions, errors)
    page = render(ctx["prefix"], handler.console_csrf, **data)
    handler.send_bytes(200, page.encode(), "text/html; charset=utf-8")
    handler.audit(who, "home", 200)


PATHS = {
    "requests": "M6 4h12a2 2 0 0 1 2 2v14H4V6a2 2 0 0 1 2-2ZM8 9h8M8 14h5",
    "connections": "M8 6h8m-3-3 3 3-3 3M16 18H8m3-3-3 3 3 3M5 6H3v12h2M19 6h2v12h-2",
    "sessions": "M3 4h18v13H3zM8 21h8M12 17v4M7 9l3 2-3 2m6 0h3",
    "next": "m9 6 6 6-6 6",
    "refresh": "M20 10a8 8 0 1 0-1 6M20 4v6h-6",
    "done": "M20 6 9 17l-5-5",
    "alert": "M12 3 2 20h20L12 3Zm0 6v4m0 3v.2",
}


def icon(name):
    return ('<svg aria-hidden="true" viewBox="0 0 24 24" width="22" height="22" fill="none" '
            'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
            f'<path d="{PATHS[name]}"/></svg>')


def deadline_text(seconds):
    if seconds <= 0:
        return "Refresh to check"
    if seconds < 60:
        return "Under 1 min left"
    if seconds < 3600:
        return f"{seconds // 60} min left"
    hours, mins = divmod(seconds // 60, 60)
    return f"{hours} hr" + (f" {mins} min" if mins else "") + " left"


def render(prefix, csrf, *, now, approvals, issues, extra, summaries, history, errors):
    base = escape(prefix)
    def row(item):
        remaining = item.deadline - now
        time_label = deadline_text(remaining) if item.deadline else ""
        urgent = ' class="soon"' if item.deadline and remaining <= 3600 else ""
        return (f'<li><a class="task" href="{base}{escape(item.href)}">'
                f'<span><strong>{escape(item.title)}</strong><small>{escape(item.detail)}</small></span>'
                f'<span{urgent}>{time_label}</span>{icon("next")}</a></li>')

    def queue(heading, items, more=0, limit=None):
        total = len(items) + more
        if not total:
            return ""
        first = "".join(map(row, items[:limit]))
        rest = ""
        if limit and len(items) > limit:
            rest = (f'<details><summary>Show {len(items)-limit} more</summary>'
                    f'<ul>{"".join(map(row, items[limit:]))}</ul></details>')
        if more:
            rest += f'<p class="note">{more} more approvals. Refresh after reviewing the first batch.</p>'
        return (f'<section class="queue"><h2>{heading} <span>{total}</span></h2>'
                f'<ul>{first}</ul>{rest}</section>')

    status = ""
    if errors:
        status = ('<div role="alert" class="notice">' + icon("alert") + '<div><strong>Some information is missing</strong>'
                  f'<p>{escape(" ".join(errors))} Refresh to try again.</p></div></div>')
    if not approvals and not extra and not issues and not errors:
        status = ('<section class="clear">' + icon("done") + '<h2>Nothing needs your attention</h2>'
                  '<p>No pending approvals or reported issues.</p></section>')
    links = []
    for label, slug, glyph, summary in zip(("Requests","Connections","Sessions"),
            ("","connections","sessions"), ("requests","connections","sessions"), summaries):
        links.append(f'<li><a class="area" href="{base}/{slug}">{icon(glyph)}'
                     f'<span><strong>{label}</strong><small>{escape(summary)}</small></span>{icon("next")}</a></li>')
    recent = ""
    if history:
        rows = []
        for event in history:
            target = "GitHub" if event["kind"] == "github" else event["target"]
            when = console.timestamp(event["at"])
            rows.append(f'<li><span>{escape(event["source"])} → {escape(target)}'
                        f'<small>{escape(inbox.LABELS[event["kind"]])} · {escape(event["state"].capitalize())}</small>'
                        f'</span><small>{when}</small></li>')
        recent = f'<section class="recent"><h2>Recent machine activity</h2><ul>{"".join(rows)}</ul></section>'
    updated = console.timestamp(now, "%H:%M %Z")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Home · ValetKey</title><style>{STYLE}</style>
<body>{console.header(base, "home", csrf)}
<main><div class="heading"><h1>Home</h1><div><small>Updated {updated}</small>
<a href="{base}/home">{icon("refresh")} Refresh</a></div></div>
<div class="layout"><div>{status}{queue("Pending approvals", approvals, extra)}
{queue("Needs attention", issues, limit=5)}</div>
<aside><section><h2>At a glance</h2><ul>{"".join(links)}</ul></section>{recent}</aside></div>
</main></body></html>"""


STYLE = console.THEME + """
*{box-sizing:border-box}
main{max-width:var(--page-width);margin:auto;padding:clamp(1.25rem,4vw,3rem) var(--page-gutter) 4rem}
h1,h2,p,ul{margin:0}ul{list-style:none;padding:0}
.heading,.heading div,.heading a,h2,.area,.notice,.recent li{display:flex;align-items:center;gap:12px}
.heading,.recent li{justify-content:space-between}
.heading{margin-bottom:1.5rem;flex-wrap:wrap}
.heading a{min-height:44px;gap:7px;text-decoration:none;font-size:.9rem;font-weight:600}
.heading a:hover{text-decoration:underline}
.heading svg,.task svg,.area svg:last-child{width:18px;height:18px}
.layout{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(20rem,1fr);gap:24px}
.layout>*{min-width:0}
.layout>div{display:flex;flex-direction:column}
.layout>div>section:last-child{flex:1 0 auto}
section,.notice{background:var(--card);border:1px solid var(--line);border-radius:14px}
section+section,.notice+section{margin-top:22px}
h2{padding:21px 22px;justify-content:space-between;font-size:1.55rem}
h2 span{font:650 1rem/1.5 var(--face);letter-spacing:0;font-variant-numeric:tabular-nums}
.queue:first-of-type h2 span{background:var(--accent);color:var(--on-accent);border-radius:7px;padding:2px 10px}
li,summary,.note{border-top:1px solid var(--line)}
li a,summary,.recent li,.note{padding:16px 22px;text-decoration:none}
li a,summary{min-height:48px}
li:last-child a,summary{border-radius:0 0 13px 13px}
li a:focus-visible,summary:focus-visible{outline-offset:-4px}
li a:hover,summary:hover{background:var(--soft)}
strong{font-weight:650}
small{display:block;line-height:1.45}
strong+small,.recent span small{margin-top:3px}
.task{display:grid;align-items:center;grid-template-columns:1fr auto auto;gap:12px}
.task span:nth-child(2),.recent li>small,.heading small{font-size:.85rem;font-variant-numeric:tabular-nums;white-space:nowrap}
.task .soon{color:var(--warn);font-weight:650}
.task svg,.area svg:last-child{color:var(--muted)}
.area svg,.notice svg{flex:none}
.area span{flex:1}
summary{font-size:.925rem;font-weight:600;cursor:pointer}
.recent li{font-size:.92rem;align-items:baseline}
.recent li>small{font-size:.78rem}
.notice{padding:18px 20px;align-items:flex-start;background:var(--warn-bg);color:var(--warn)}
.clear{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:3rem 1.25rem}
.clear svg{width:46px;height:46px;border-radius:50%;background:var(--ok-bg);color:var(--ok);padding:10px}
.clear h2{justify-content:center;padding:12px 0}
@media(max-width:820px){.layout{grid-template-columns:1fr;gap:20px}}
@media(max-width:560px){
.heading{margin-bottom:16px;gap:6px}
.heading div{flex-direction:column-reverse;gap:0;align-items:end}
.heading a{min-height:44px}
h2{padding:18px 16px;font-size:1.4rem}
li a,summary,.recent li{padding:14px 16px}
.task{grid-template-columns:1fr auto;gap:4px 10px}
.task span:nth-child(2):empty{display:none}
.task svg{grid-column:2;grid-row:1/3}
.recent li{flex-wrap:wrap;gap:4px}
}
"""
