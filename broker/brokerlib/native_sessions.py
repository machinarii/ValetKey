"""Advisory Claude login reports and owner-controlled launcher grants."""
import hmac
from .console import header
import re
from html import escape
from .approvals import Refused
from .connections import STYLE, timestamp

METHODS = {"claude.ai":"Native OAuth", "oauth_token":"Setup token", "none":"Signed out",
           "unknown":"Unavailable", "api_key":"API key", "api_key_helper":"API key helper",
           "third_party":"Third party"}
FRESH = 900


def handle(store, who, msg, stable=None, *, session_verified=False):
    routes, config = store.policy()
    now = int(store.clock())
    db = store.db
    db.execute("""CREATE TABLE IF NOT EXISTS native_sessions(
        node TEXT PRIMARY KEY, device TEXT, method TEXT, expiry INTEGER, seen INTEGER,
        allowed_until INTEGER, revision INTEGER)""")
    if msg["op"] == "native-report":
        if who not in routes.agent_nodes or not isinstance(stable,str) or not re.fullmatch(r"n[A-Za-z0-9]+CNTRL",stable):
            raise Refused(403,"Registered agent device required")
        report = msg["report"]
        if not isinstance(report,dict) or set(report) != {"method","expiry"}:
            raise Refused(400,"Invalid report")
        method, expiry = report["method"], report["expiry"]
        if (not isinstance(method,str) or method not in METHODS or type(expiry) is not int
                or not 0 <= expiry <= 4102444800 or (expiry and method != "claude.ai")):
            raise Refused(400,"Invalid report")
        row = db.execute("SELECT * FROM native_sessions WHERE node=?", (who,)).fetchone()
        valid = method=="claude.ai" and (not expiry or expiry>now)
        same = row and row["device"]==stable and valid
        until = row["allowed_until"] if same else 0
        changed = not row or row["device"]!=stable or row["method"]!=method or row["allowed_until"]!=until
        revision = (row["revision"] if row else 0) + int(changed)
        db.execute("INSERT OR REPLACE INTO native_sessions VALUES (?,?,?,?,?,?,?)",
                   (who,stable,method,expiry,now,until,revision))
        return {"allowed":until>now, "until":until, "now":now}

    if who not in config.owner_nodes:
        raise Refused(403,"Approver device required")
    ticket = store.paired(who)
    if msg.get("action"):
        node = msg["node"]
        row = db.execute("SELECT * FROM native_sessions WHERE node=?", (node,)).fetchone()
        if node not in routes.agent_nodes or not row or str(row["revision"]) != msg["revision"]:
            raise Refused(409,"Machine changed. Reload before deciding.")
        until = 0
        if msg["action"] == "allow":
            if (row["method"] != "claude.ai" or not 0 <= now-row["seen"] < FRESH
                    or (row["expiry"] and row["expiry"]<=now)):
                raise Refused(409,"A recent native login report is required")
            until = min(now+3600,row["expiry"] or now+3600)
        elif msg["action"] != "revoke":
            raise Refused(400,"Unknown decision")
        if not session_verified:
            store.authenticate(who,store.seed(who,ticket),msg["code"])
        db.execute("UPDATE native_sessions SET allowed_until=?, revision=revision+1 WHERE node=?", (until,node))
    rows = []
    for node in sorted(routes.agent_nodes):
        row = db.execute("SELECT * FROM native_sessions WHERE node=?", (node,)).fetchone()
        item = dict(node=node, setup=routes.for_org("local").allows_claude_setup_token(node,"claude-code-oauth-"+node))
        if row:
            item.update({key:row[key] for key in ("seen","method","expiry","allowed_until","revision")})
        rows.append(item)
    return {"rows":rows,"now":now}


def render(data, token, base, csrf=""):
    sections = []
    now = data["now"]
    for row in data["rows"]:
        node = escape(row["node"])
        method = row.get("method","unknown")
        expiry = row.get("expiry",0)
        until = row.get("allowed_until",0)
        fresh = "seen" in row and 0 <= now-row["seen"] < FRESH
        ready = fresh and method=="claude.ai" and (not expiry or expiry>now)
        if not fresh:
            status = "This report expired after 15 minutes." if "seen" in row else "No report yet."
            status += f' Run <code>claude-remote --status</code> on {node}, then <a href="{base}">refresh reports</a>.'
        elif expiry and expiry<=now:
            status = "Login expired. Sign in again with native Claude Code and send a new report."
        elif method=="none":
            status = "Remote Control needs a native Claude Code login. Sign in on this machine and send a new report."
        elif not ready:
            status = "Remote Control requires a native Claude Code login. A setup token or API key cannot authorize it."
        elif expiry and expiry-now<=86400:
            status = "Login expires within 24 hours. Reauthenticate soon."
        else:
            status = "Native login available."
        if ready and until > now:
            status += f" Run <code>claude-remote</code> on {node} to start Remote Control."
        elif ready:
            status += " Approve new launches below to enable Remote Control."
        control = ""
        if until>now or ready:
            action, label = ("revoke","Revoke launch access") if until>now else ("allow","Allow launches for up to 1 hour")
            control = f"""<form method="post" action="{base}#machine-{node}">
<input type="hidden" name="token" value="{token}"><input type="hidden" name="node" value="{node}">
<input type="hidden" name="revision" value="{row['revision']}"><input type="hidden" name="action" value="{action}">
<button aria-label="{label} on {node}" class="{'danger' if action=='revoke' else ''}">{label}</button></form>"""
        report = "Last report " + timestamp(row["seen"]) if "seen" in row else ""
        if expiry:
            report += " · Login expiry " + timestamp(expiry)
        sections.append(f"""<section id="machine-{node}"><div class="bar"><h2>{node}</h2>
<span class="pill{' approved' if until>now else ''}">{'Launch allowed until '+timestamp(until) if until>now else 'Launch blocked'}</span></div>
<aside><p><b>Reported sign-in</b> · {METHODS[method]}</p>
<p>{status}</p>
{f'<small>{report}</small>' if report else ''}
<small>Model sign-in · Setup-token route {'configured' if row['setup'] else 'absent'}. Separate from Remote Control.</small>
{control}</aside></section>""")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Claude sessions · ValetKey</title><style>{STYLE}</style>
{header(base.rsplit("/",1)[0],"sessions",csrf)}
<main class="sessions"><h1>Claude sessions</h1>
<p>Control which machines can start Remote Control through <code>claude-remote</code>.
Revoking access does not stop running sessions or block the native CLI.</p>
<a href="{base}">Refresh reports</a>
<details><summary>How to update sign-in reports</summary><div class="bar">
<p>Run <code>claude-remote --status</code> as the user who runs Claude on the agent machine.
Reports come from the machine and stay current for 15 minutes. Refresh this page after sending a report.</p>
</div></details>
{''.join(sections) or '<p>No agent machines configured.</p>'}</main></html>"""


def serve(handler, who):
    ctx = handler.server.ctx
    token = hmac.digest(ctx["page_token"].encode(),("sessions/"+who+"/"+handler.console_session).encode(),"sha256").hex()
    request = {}
    if handler.command=="POST":
        form = handler.body(who,"sessions","application/x-www-form-urlencoded",1024)
        if form is None:
            return
        if not hmac.compare_digest(token.encode(),form.get("token","").encode()) or not form.get("action"):
            return handler.deny(who,"sessions",403,"Reload the page")
        request = {k:form.get(k,"") for k in ("node","revision","action")}
    elif handler.command!="GET":
        return handler.deny(who,"sessions",405,"GET or POST required")
    data = handler.approval_call(who,op="native-sessions",**request)
    if data is not None:
        page = render(data,token,escape(ctx["prefix"]+"/sessions"),handler.console_csrf)
        handler.send_bytes(200,page.encode(),"text/html; charset=utf-8")
        handler.audit(who,"sessions",200)
