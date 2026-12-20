"""Paired-device preferences and owner sign-in controls. All mutations go through the worker."""
import hmac
import json
from html import escape as e
from urllib.parse import parse_qs

from . import console, owner_settings

SCRIPT = """
document.querySelectorAll('[data-show]').forEach(button => {
  button.hidden = false;
  button.onclick = () => {
    const input = document.getElementById(button.dataset.show);
    input.type = input.type === 'password' ? 'text' : 'password';
    button.textContent = input.type === 'password' ? 'Show' : 'Hide';
    button.setAttribute('aria-label', button.textContent+' '+input.labels[0].textContent.toLowerCase());
  };
});
const nextPassword = document.getElementById('new');
if (nextPassword) {
  const confirm = document.getElementById('confirm');
  const update = () => {
    const count = Array.from(nextPassword.value.normalize()).length;
    document.querySelector('meter').value = count;
    document.getElementById('count').textContent = count < 15 ? (15-count)+' more needed' : count+' characters';
    confirm.setCustomValidity(confirm.value.normalize() === nextPassword.value.normalize() ? '' : 'Passwords do not match.');
  };
  confirm.oninput = nextPassword.oninput = update;
}
document.querySelectorAll('[data-passkey]').forEach(button => {
  const note = button.form.querySelector('[role=status]');
  button.onclick = async () => {
    const create = button.dataset.passkey === 'create';
    const parse = create ? 'parseCreationOptionsFromJSON' : 'parseRequestOptionsFromJSON';
    if (!window.PublicKeyCredential || !PublicKeyCredential[parse]) {
      note.textContent = 'Use a current browser with passkey support over HTTPS.';
      return;
    }
    button.disabled = true;
    try {
      const publicKey = PublicKeyCredential[parse](JSON.parse(button.dataset.options));
      const key = await navigator.credentials[create ? 'create' : 'get']({publicKey});
      button.form.elements.response.value = JSON.stringify(key.toJSON());
      button.form.requestSubmit();
    } catch {
      note.textContent = 'Passkey verification did not finish. Try again or use your authenticator.';
      button.disabled = false;
    }
  };
});
document.querySelectorAll('th button[data-sort]').forEach(button => {
  button.onclick = () => {
    const table = button.closest('table'), body = table.tBodies[0], th = button.parentElement;
    const asc = th.getAttribute('aria-sort') !== 'ascending';
    table.querySelectorAll('th').forEach(h => h.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', asc ? 'ascending' : 'descending');
    const value = row => row.cells[th.cellIndex].dataset.value || row.cells[th.cellIndex].textContent;
    [...body.rows].sort((a,b) => (asc ? 1 : -1)*value(a).localeCompare(value(b),undefined,{numeric:true}))
      .forEach(row => body.appendChild(row));
  };
});
"""

STYLE = console.THEME + """
*{box-sizing:border-box}
main{max-width:var(--page-width);padding:20px var(--page-gutter) 64px;margin:auto}
.layout{display:grid;grid-template-columns:13rem minmax(0,1fr);gap:clamp(16px,4vw,64px);align-items:start}
aside{display:grid;position:sticky;top:20px}
aside a{font-weight:550;text-decoration:none;min-height:44px;padding:10px 0}
aside a:hover{text-decoration:underline}
section{padding:clamp(16px,3vw,32px);background:var(--card);border:1px solid var(--line);border-radius:12px;margin-bottom:18px}
section>:first-child,h2,h3{margin-top:0}
h2{margin-bottom:10px}h3{font-size:1rem;margin-bottom:4px}
p{margin:6px 0 16px;max-width:65ch}
section>:last-child,details p:last-child{margin-bottom:0}
label{display:block;font-weight:600;margin:16px 0 5px}
input,select,button{border:1px solid var(--line);border-radius:8px;font:inherit;padding:10px 14px}
input,select{display:block;width:100%;min-width:0}
button{border:0;font-weight:650}
button:hover{filter:brightness(.94)}
form>button{margin-top:16px}
[role=status]:empty{display:none}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.pair>div{min-width:0}
.notice,.warning{border-radius:8px;padding:12px 16px;background:var(--ok-bg)}
.warning{background:var(--warn-bg)}
details{border-top:1px solid var(--line)}
summary{cursor:pointer;padding:17px 0;font-weight:650;min-height:48px}
summary span{float:right;color:var(--muted);font-weight:500;font-size:.9rem}
details[open]{padding-bottom:20px}
.secret{position:relative}
.secret input{padding-right:76px}
.secret button{position:absolute;right:3px;top:0;bottom:0;background:none;color:#343438}
meter{width:100%;display:block;height:12px;margin-top:6px}
.hint{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
code{display:block;font-size:1.15rem;user-select:all;margin:18px 0}
.table{overflow-x:auto}
table{border-collapse:collapse;text-align:left;width:100%;font-size:.925rem;font-variant-numeric:tabular-nums}
th,td{padding:12px 12px 12px 0;border-bottom:1px solid var(--line)}
th{padding-block:0}
th button{font-weight:550;padding:0;background:none;color:var(--fg);white-space:nowrap}
th button:after{content:" ↕"}th[aria-sort=ascending] button:after{content:" ↑"}th[aria-sort=descending] button:after{content:" ↓"}
td strong{display:block}
.current{color:var(--ok);font-weight:650}
@media(max-width:850px){
.layout{display:block}aside{position:static;display:flex;flex-wrap:wrap;gap:0 18px;margin-bottom:12px}
aside a{font-size:.925rem}main{padding-top:4px}
}
@media(max-width:580px){
.pair{grid-template-columns:1fr;gap:0}form>button{width:100%}
summary span{display:block;float:none;margin-left:1.1em}
table,tbody,thead,tr,td{display:block}thead tr{display:flex;flex-wrap:wrap}
th,td{border:0;padding:0 10px 0 0}
tr{border-bottom:1px solid var(--line);padding:10px 0}thead tr{padding:0}
td strong{display:inline;margin-right:10px}
td:last-child:before{content:"First login · "}
th button{font-size:.82rem}
}
"""


def passkey_button(options, create):
    label = "Create passkey" if create else "Use a passkey"
    return f"""<input type="hidden" name="response">
<button type="button" class="secondary" data-passkey="{'create' if create else 'get'}"
 data-options="{e(json.dumps(options))}">{label}</button><p role="status"></p>
<noscript>Passkeys require JavaScript.</noscript>"""


def alternatives(url, csrf, challenge, result):
    start = (f'<form method="post" action="{url}"><input type="hidden" name="token" value="{csrf}">'
             f'<input type="hidden" name="challenge" value="{e(challenge)}">')
    output = ""
    if result.get("options"):
        output += start + passkey_button(result["options"], False) + f'</form><script>{SCRIPT}</script>'
    if result.get("recovery"):
        output += ('<details><summary>Use a recovery code</summary>' + start +
                   '<label for="recovery">Single-use recovery code</label>'
                   '<input type="password" id="recovery" name="recovery" autocomplete="off" required>'
                   '<button class="secondary">Use code and sign in</button></form></details>')
    return output


def password(name, label, field="current"):
    return f"""<label for="{name}">{label}</label><div class="secret">
<input id="{name}" name="{field}" type="password" autocomplete="{'current' if field=='current' else 'new'}-password" required>
<button hidden type="button" data-show="{name}" aria-label="Show {e(label.lower())}" aria-controls="{name}">Show</button></div>"""


def options(values, selected):
    return "".join(f'<option value="{e(str(v))}"{" selected" if v == selected else ""}>{e(label)}</option>'
                   for v, label in values)


def devices(rows):
    output = []
    for row in rows:
        status = '<span class="current">Current session</span>' if row["current"] else (
            "Signed in" if row["active"] else "Signed out")
        output.append(f"""<tr><td><strong>{e(row['name'])}</strong>{e(row['browser'])}</td>
<td>{status}</td><td data-value="{row['first']}">{console.timestamp(row['first'], '%d %b %Y %H:%M:%S %Z')}</td></tr>""")
    return "".join(output)


def render(base, csrf, token, who, data, result, saved=False):
    def form(action):
        return (f'<form method="post" action="{base}/settings">'
                f'<input type="hidden" name="token" value="{token}">'
                f'<input type="hidden" name="action" value="{action}">')

    minutes = options([(v, f"{v} minute" + ("s" if v != 1 else "")) for v in owner_settings.MINUTES], data["minutes"])
    mode = options([("logout", "Log out"), ("lock", "Lock")], data["action"])
    zone = options([(z, z.replace("_", " ")) for z in owner_settings.zones()], data["zone"])
    feedback = '<p class="notice" role="status">Settings saved.</p>' if saved else ""
    if "code" in result:
        feedback = f"""<section class="warning" role="status"><h2>Save this recovery code now</h2>
<p>Keep it offline. It works once on {e(who)} after your password. Your previous code no longer works.</p>
<code>{e(result['code'])}</code><a href="{base}/settings">I’ve saved it</a></section>"""
    if "options" in result:
        feedback = f"""<section><h2>Finish setting up your passkey</h2>
<p>Use your device or security key within two minutes.</p>{form('register')}
{passkey_button(result['options'], True)}</form></section>"""
    if data["passkey"]:
        manage = (form("remove-passkey") + password("remove", "Current password") +
                  '<button class="danger">Remove passkey</button></form>')
    elif data["supported"]:
        manage = form("enroll") + password("enroll", "Current password") + '<button>Set up passkey</button></form>'
    else:
        manage = '<p>Install python3-fido2 on the broker and restart the approval worker to enable passkeys.</p>'
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Settings · ValetKey</title><style>{STYLE}</style><body>{console.header(base, "settings", csrf)}
<main><h1>Settings</h1><div class="layout"><aside aria-label="Settings sections">
<a href="#preferences">Session &amp; time</a><a href="#password">Password</a>
<a href="#security">Two-step login</a><a href="#devices">Devices</a></aside><div>
{feedback}
<section id="preferences"><h2>Session timeout</h2><p>Opening a page or submitting a form on <strong>{e(who)}</strong> restarts the timer.</p>
{form("preferences")}<div class="pair"><div><label for="minutes">After inactivity</label>
<select name="minutes" id="minutes">{minutes}</select></div>
<div><label for="mode">Timeout action</label><select id="mode" name="mode">{mode}</select></div></div>
<p class="muted">Lock reopens your last page after sign-in. Log out starts at Home. Both require two steps. Longer timeouts apply at your next sign-in.</p>
<label for="zone">Time zone</label><select id="zone" name="zone">{zone}</select>
<button>Save preferences</button></form></section>
<section id="password"><h2>Change password</h2>
<p>One ValetKey password covers all paired devices. Your vault password and encryption keys stay separate.</p>
<p class="warning">Changing this password signs you out everywhere immediately.</p>
{form("password")}{password("current","Current password")}{password("new","New password","new")}
<meter min="0" max="15" value="0" aria-label="Minimum password length"></meter>
<div class="hint"><small>15 to 256 characters</small><small id="count"></small></div>
{password("confirm","Confirm new password","confirm")}<button>Change password</button></form></section>
<section id="security"><h2>Two-step login</h2>
<p>After your password, verify with one of the methods set up for {e(who)}.</p>
<details><summary>Authenticator app <span>Paired</span></summary>
<p>Scan a new QR code to replace your authenticator. Confirm the new code to retire the old one, sign out and reset this device’s passkey, recovery code and preferences.</p>
{form("pair")}{password("pair","Current password")}<button class="secondary">Set up replacement</button></form></details>
<details><summary>Passkey <span>{"Registered" if data["passkey"] else "Not set up" if data["supported"] else "Unavailable"}</span></summary>
<p>Use a screen lock or security key to verify on this device.</p>{manage}</details>
<details><summary>Recovery code <span>{"Ready" if data["recovery"] else "Not set up"}</span></summary>
<p>Keep a single-use backup offline in case you lose your authenticator. Creating a code replaces any previous code.</p>
{form("recover")}{password("recover","Current password")}<button class="secondary">{"Replace" if data["recovery"] else "Create"} recovery code</button></form></details></section>
<section id="devices"><h2>Devices</h2><p>Owner devices that have signed in since pairing. Each shows the last browser used.</p>
<div class="table"><table aria-label="Owner device sign-ins"><thead><tr>
<th scope="col"><button data-sort>Device</button></th><th scope="col"><button data-sort>Login status</button></th>
<th scope="col"><button data-sort>First login</button></th></tr></thead><tbody>{devices(data["devices"])}</tbody></table></div>
{form("signout-others")}<button class="secondary">Sign out other devices</button></form></section>
</div></div></main><script>{SCRIPT}</script></body></html>"""


def serve(handler, who, query):
    ctx = handler.server.ctx
    session = handler.console_session
    token = hmac.digest(ctx["page_token"].encode(), f"settings/{who}/{session}".encode(), "sha256").hex()

    def call(form):
        return handler.approval_call(who, op="console-settings", session=session, form=form)

    result = {}
    if handler.command == "POST":
        form = handler.body(who, "settings", "application/x-www-form-urlencoded", 24576)
        if form is None:
            return
        if not hmac.compare_digest(form.pop("token", "").encode(), token.encode()):
            return handler.deny(who, "settings", 403, "Reload Settings and try again.")
        result = call(form)
        if result is None:
            return
        if result.get("updated"):
            return console.redirect(handler, who, "/login?next=settings&changed=1", "")
        if "ticket" in result:
            return console.redirect(handler, who, "/pair/" + result["ticket"])
        if not result:
            return console.redirect(handler, who, "/settings?saved=1")
    elif handler.command != "GET":
        return handler.deny(who, "settings", 405, "Use GET or POST.")
    data = call({"action": "view"})
    if data is None:
        return
    page = render(e(ctx["prefix"]), handler.console_csrf, token, who, data, result, "saved" in parse_qs(query))
    handler.send_bytes(200, page.encode(), "text/html; charset=utf-8")
    handler.audit(who, "settings", 200)
