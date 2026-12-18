"""Signed-in machine activity, grouped by requesting agent."""
from datetime import datetime, timezone
from html import escape

from .console import THEME, header

STYLE = """
*{box-sizing:border-box}
main{max-width:1180px;margin:auto;padding:24px 4vw 54px}
.bar,summary{display:flex;align-items:center;justify-content:space-between;gap:12px}
h1,h2,h3,p{margin:0 0 12px}h3{font-size:1rem}
.grid{display:grid;align-items:stretch;grid-template-columns:minmax(0,1fr) 360px;gap:18px;margin:20px 0}
section,aside,details{background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
aside,summary,.bar{padding:19px}summary{cursor:pointer;font-weight:650}
.bar{border-bottom:1px solid var(--line);flex-wrap:wrap}.bar h2{margin:0}
nav{display:flex;gap:4px;flex-wrap:wrap}main nav a,.pill{border-radius:7px;padding:5px 9px;font-size:13px;text-decoration:none;background:var(--soft);color:var(--fg)}
main nav a[aria-current]{background:var(--accent);color:var(--on-accent)}
.approved{color:var(--ok);background:var(--ok-bg)}.pending{background:var(--warn-bg);color:var(--warn)}
aside h2{margin:12px 0}form{margin:14px 0 0}form,aside hr{border:0;border-top:1px solid var(--line);padding-top:14px}
input[type=checkbox]{flex:none;width:20px;height:20px;margin-right:10px}.option{display:flex;align-items:center;min-height:44px}button,select{min-height:44px}
label{display:block;font-size:.9rem;font-weight:600;line-height:1.4}
summary::after{content:"+";font:500 1.35rem/1 var(--face)}
details[open]>summary::after{content:"−"}
summary::-webkit-details-marker{display:none}
button,select,input{font:inherit;border-radius:8px;padding:10px;border:1px solid #b2bece;width:100%;margin:6px 0;color:inherit;background:white}
button{border:0}button:hover{filter:brightness(.94)}
.note{margin:14px 0;padding:12px;background:var(--ok-bg);border-radius:8px}
.caution{color:var(--warn);background:var(--warn-bg);padding:12px;border-radius:8px}
details{margin:16px 0}.bar a{font-size:13px}
main nav a,.bar a{display:inline-flex;align-items:center;min-height:44px}
main nav a:focus-visible,.row:focus-visible{outline-offset:-4px}
.login main{width:min(100%,30rem);padding:clamp(30px,9vh,110px) 18px;text-align:center}
.login-brand{margin-bottom:24px}
.signin{text-align:left;padding:clamp(22px,5vw,38px);box-shadow:0 14px 38px #1d1d1f0b;margin-bottom:22px}
.signin h1{font-size:clamp(1.85rem,6vw,2.32rem);margin:8px 0 14px}
.signin .eyebrow{font:700 .76rem var(--face);letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.signin .device{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;background:var(--soft);border-radius:7px;padding:12px 14px;margin:22px 0;font-size:.92rem}
.signin form{border:0;margin:0;padding:0}
.signin input,.signin button{min-height:50px}
.signin .otp{margin-bottom:10px}
.signin button{margin:8px 0 16px}
.signin small{display:block}
main.sessions{max-width:880px}
.sessions section{margin:20px 0}
.sessions aside{border:0}
.sessions form{display:flex;align-items:end;gap:16px;flex-wrap:wrap}
.sessions form button{flex:1 1 260px}
.sessions form button{margin:0;min-height:48px}
.sessions .bar h2{font-family:var(--face);font-size:1.15rem;font-weight:650;letter-spacing:0}
.sessions code{font-size:.92em}
.sessions aside p{margin:0 0 6px}
.sessions aside small{display:block;margin:10px 0}
@media(max-width:600px){main nav{display:grid;grid-template-columns:repeat(3,1fr);width:100%}
main nav a{justify-content:center;padding:6px 3px;text-align:center}
.bar,aside,summary{padding:16px}
.sessions .bar{gap:8px}
}
""" + THEME


def timestamp(value):
    return datetime.fromtimestamp(value,timezone.utc).strftime("%d %b %H:%M UTC") if value else "No expiry"


ENROLLMENT_ERROR = ('<p role="alert">Machine requests are unavailable. '
                    'Check agent-pins.json on the broker.</p>')


def render(data, prefix, csrf):
    from .inbox import LABELS
    groups = {}
    for job in data["jobs"]:
        groups.setdefault(job["source"], []).append(job)
    sections = []
    for source, jobs in sorted(groups.items()):
        rows = []
        for job in jobs:
            target = "GitHub" if job["kind"] == "github" else job["target"]
            label = LABELS[job["kind"]]
            state = "Needs review" if job["state"] == "pending" else job["state"].capitalize()
            rows.append(f'<a class="bar" href="{prefix}/#job-{job["id"]}">'
                        f'<span>{escape(target)} · {label}</span>'
                        f'<small>{state} · {timestamp(job["expires"])}</small></a>')
        sections.append(f'<section><div class="bar"><h2>From {escape(source)}</h2></div>{"".join(rows)}</section>')
    content = "".join(sections) or '<p>No pending or active machine requests.</p>'
    if data.get("enrollment_error"):
        content = ENROLLMENT_ERROR
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connections · ValetKey</title><style>{STYLE}</style>
<body>{header(prefix, "connections", csrf)}<main class="sessions">
<h1>Connections</h1>
<p>Choose a request to review its scope and expiry or revoke access.</p>
{content}<a href="{prefix}/">All requests and recent activity</a></main></body></html>"""


def serve(handler, who):
    if handler.only("GET", who, "connections"):
        return
    data = handler.approval_call(who, op="owner-jobs", session=handler.console_session, body={"action":"inbox"})
    if data is not None:
        page = render(data, escape(handler.server.ctx["prefix"]), handler.console_csrf)
        handler.send_bytes(200, page.encode(), "text/html; charset=utf-8")
        handler.audit(who, "connections", 200)
