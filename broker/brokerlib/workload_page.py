"""Owner-only, server-rendered workload controls."""
import hmac
from html import escape as e

from .connections import STYLE as CONNECTION_STYLE, timestamp
from .console import header, redirect

STYLE = CONNECTION_STYLE + """
main section{margin:16px 0 28px}.bar>*{min-width:0;overflow-wrap:anywhere}
.bar form{display:flex;gap:12px;align-items:end;flex-wrap:wrap;border:0;margin:0;padding:0}.bar button,.bar select{width:auto;margin:0}
.bar select{display:block}.bar:last-child{border-bottom:0}
"""


def render(data, prefix, csrf, token):
    def form(action, label, **fields):
        hidden = "".join(f'<input type="hidden" name="{k}" value="{e(str(v))}">'
                         for k, v in dict(action=action, token=token, **fields).items())
        duration = ('<label>Duration <select name="ttl"><option value="900">15 minutes</option>'
                    '<option value="3600">1 hour</option></select></label>' if action == "start" else "")
        target = e(fields["name"] + (" · " + fields["bundle"] if action == "start" else ""))
        style = "danger" if action == "revoke" else "submit"
        return (f'<form method="post" action="{prefix}/workloads">{hidden}{duration}'
                f'<button class="{style}" aria-label="{label} · {target}">{label}</button></form>')

    rows = []
    for name, agent in data["agents"].items():
        active = agent["active"]
        for bundle, binding in agent["options"].items():
            if active and active["bundle"] != bundle:
                continue
            scope = data["bundles"][bundle]
            state = "Until " + timestamp(active["expires"]) if active else "Inactive"
            controls = (form("revoke", "End session", name=name, expires=active["expires"]) if active else
                        form("start", "Start session", name=name, bundle=bundle, binding=binding))
            rows.append(f"""<div class="bar"><div><h3>{e(name)} · {e(agent['node'])}</h3>
<strong>{e(bundle)}</strong> · {e(', '.join(scope['methods']))} · {e(', '.join(scope['routes']))}
<br>{state}</div>{controls}</div>""")
    inventory = []
    for r in data["routes"]:
        seen = timestamp(r["last"]) if r["last"] else "No observed requests"
        if r["stale"]:
            seen += " · Review after 30 days of inactivity"
        inventory.append(f'<div class="bar"><div><strong>{e(r["route"])}</strong> · {e(r["item"])} · {e(r["source"])}'
                         f'<br>Route expiry · {timestamp(r["expiry"])}</div><span>{seen}</span></div>')
    events = "".join(f'<div class="bar"><span>{timestamp(row["at"])} · {e(row["actor"])} · '
                     f'{e(row["agent"])}</span><strong>{e(row["event"])} {e(row["detail"])}</strong></div>'
                     for row in data["history"])
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Agent access · ValetKey</title>
<style>{STYLE}</style>{header(prefix, "workloads", csrf)}<main><a href="{prefix}/">Back to requests</a><h1>Agent access</h1>
<p>Start a temporary session to allow the listed API calls. Each machine can have one session at a time.
Ending a session blocks new calls. Calls in progress may finish.</p>
<section><div class="bar"><h2>API access sessions</h2></div>{''.join(rows) or '<div class="bar">No agents configured. Add agents and their allowed routes in workloads.toml on the broker.</div>'}</section>
<h2>API routes</h2><p>Last request allowed by the broker. The upstream service may still refuse it.</p>
<section>{''.join(inventory) or '<div class="bar">No API routes</div>'}</section>
<h2>Recent decisions</h2><section>{events or '<div class="bar">No decisions yet</div>'}</section></main></html>"""


def serve(handler, who):
    ctx, session = handler.server.ctx, handler.console_session
    token = hmac.digest(ctx["page_token"].encode(), ("workloads/"+session).encode(), "sha256").hex()
    body = {"action": "view"}
    if handler.command == "POST":
        body = handler.body(who, "workloads", "application/x-www-form-urlencoded", 1024)
        if body is None:
            return
        if not hmac.compare_digest(body.pop("token", "").encode(), token.encode()):
            return handler.deny(who, "workloads", 403, "Reload access before making changes")
    elif handler.command != "GET":
        return handler.deny(who, "workloads", 405, "GET or POST required")
    data = handler.approval_call(who, op="workload-admin", session=session, body=body)
    if data is None:
        return
    if handler.command == "POST":
        return redirect(handler, who, "/workloads")
    page = render(data, e(ctx["prefix"]), handler.console_csrf, token)
    handler.send_bytes(200, page.encode(), "text/html; charset=utf-8")
