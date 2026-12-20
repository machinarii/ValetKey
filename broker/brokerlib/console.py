"""Short-lived owner console sessions. Only the approval worker validates either factor."""
import hashlib
import hmac
import re
import secrets
import unicodedata
from contextvars import ContextVar
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from html import escape
from http.cookies import SimpleCookie, CookieError
from urllib.parse import parse_qs

from . import owner_settings, passkeys
from .approvals import DEFAULT_IDLE_MINUTES, Refused
from .approval_rpc import CHALLENGE_EXPIRED, WRONG_PASSWORD, TOO_MANY

TTL = DEFAULT_IDLE_MINUTES * 60
CHALLENGE_TTL = 120
COOKIE = "__Secure-vk-console"


class CodeError(str):
    """A known sign-in error safe to show beside a fresh input."""
    def __new__(cls, message, status):
        error = super().__new__(cls, message)
        error.status = status
        return error


def _verifier(password, salt):
    # Standard-library scrypt, OWASP's 32 MiB profile. Only the worker sees the verifier.
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=3,
                          maxmem=64 * 1024 * 1024, dklen=32)


def set_password(store, password):
    password = unicodedata.normalize("NFC", password)
    if not 15 <= len(password) <= 256 or not password.strip() or any(c in password for c in "\r\n\0"):
        raise Refused(400, "Use a password of 15 to 256 characters on one line.")
    salt = secrets.token_bytes(16)
    store.db.execute("INSERT OR REPLACE INTO owner_password(id,salt,verifier) VALUES(1,?,?)",
                     (salt, _verifier(password, salt)))
    store.console_sessions.clear()
    store.console_challenges.clear()
    store.ceremonies.clear()
    return {"updated": True}


def _check_password(store, password, now):
    # Share the attempt limit across all devices that can use the same password.
    row = store.db.execute("SELECT * FROM owner_password WHERE id=1").fetchone()
    if not row:
        raise Refused(403, "Set a password on the broker first with sudo valetkey-broker approval password")
    failures = row["failures"] if now < row["until_time"] else 0
    if failures >= 5:
        raise Refused(429, TOO_MANY)
    password = unicodedata.normalize("NFC", password)
    if len(password) > 256 or not hmac.compare_digest(_verifier(password, row["salt"]), row["verifier"]):
        store.db.execute("UPDATE owner_password SET failures=?,until_time=? WHERE id=1",
                         (failures + 1, now + 300))
        raise Refused(403, WRONG_PASSWORD)
    store.db.execute("UPDATE owner_password SET failures=0,until_time=0 WHERE id=1")


display_zone = ContextVar("display_zone", default="UTC")


def timestamp(value, fmt="%d %b %H:%M %Z"):
    try:
        zone = ZoneInfo(display_zone.get())
    except (ZoneInfoNotFoundError, ValueError):
        zone = timezone.utc
    return datetime.fromtimestamp(value, zone).strftime(fmt)


def session(store, who, stable, msg):
    conf = store.policy()[1]
    if not stable or who not in conf.owner_nodes:
        raise Refused(403, "Registered approver device required")
    ticket = store.paired(who)
    sessions = store.console_sessions
    challenges = store.console_challenges
    now = int(store.clock())
    key = (who, stable)
    if msg["op"] == "console-password":
        _check_password(store, msg.get("password", ""), now)
        challenge = secrets.token_hex(32)
        binding = hashlib.sha256(challenge.encode()).digest()
        challenges[key] = (binding, now, ticket)
        result = {"challenge": challenge}
        device = owner_settings.device(store, key, ticket)
        if device:
            result["recovery"] = bool(device["recovery"])
            if device["credential"] and passkeys.Fido2Server:
                result["options"] = passkeys.begin(store, key, binding, conf.tailnet_name, device["credential"])
        return result
    if msg["op"] == "console-login":
        digest, start, pairing = challenges.get(key, (b"", 0, None))
        if (ticket != pairing or not 0 <= now-start < CHALLENGE_TTL or not hmac.compare_digest(
                digest, hashlib.sha256(msg.get("challenge", "").encode()).digest())):
            raise Refused(403, CHALLENGE_EXPIRED)
        if "recovery" in msg or "response" in msg:
            # One attempt per password proof for either alternate factor.
            del challenges[key]
            if "recovery" in msg:
                owner_settings.consume_recovery(store, key, ticket, msg["recovery"])
            else:
                device = owner_settings.device(store, key, ticket)
                if not device or not device["credential"]:
                    raise Refused(403, "No passkey registered.")
                passkeys.finish(store, key, digest, conf.tailnet_name, msg["response"], device["credential"])
        else:
            store.authenticate(who, store.seed(who, ticket), msg.get("code", ""))
            del challenges[key]
        device = owner_settings.record_login(store, key, ticket, msg.get("browser"), now)
        token = secrets.token_hex(32)
        ttl = device["minutes"] * 60
        sessions[key] = (hashlib.sha256(token.encode()).digest(), now, ticket, ttl)
        return {"session": token, "ttl": ttl}
    digest, last_activity, pairing, *limit = sessions.get(key, (b"", 0, None))
    ttl = limit[0] if limit else TTL
    if key in sessions and (ticket != pairing or not 0 <= now-last_activity < ttl):
        del sessions[key]
    valid = (key in sessions and
             hmac.compare_digest(digest, hashlib.sha256(msg.get("session","").encode()).digest()))
    if msg["op"] == "console-logout":
        challenges.pop(key, None)
        if valid:
            del sessions[key]
        return {"signed_in": False}
    if msg["op"] == "console-settings":
        if not valid:
            raise Refused(403, "Sign in again.")
        return owner_settings.handle(store, key, ticket, msg, now, conf)
    if valid and msg["op"] == "console-check":
        device = owner_settings.device(store, key, ticket)
        # Only the entry service's interactive navigation path renews the session.
        # An OAuth callback, status check or expired cookie cannot restart it.
        if msg.get("navigate") is True:
            last_activity = now
            sessions[key] = (digest, last_activity, pairing, ttl)
        return dict(signed_in=True, remaining=last_activity+ttl-now, action=device["action"],
                    zone=device["zone"], last_activity=last_activity)
    return {"signed_in": valid}


TIMEOUT_SCRIPT = """
(() => {
  const timer = document.currentScript.previousElementSibling.dataset;
  let last = Number(timer.activity), end = Date.now() + Number(timer.seconds)*1000;
  let timeout;
  function check() {
    clearTimeout(timeout);
    const left = end - Date.now();
    if (left > 0) {
      timeout = setTimeout(check, left + 20);
      return;
    }
    document.documentElement.replaceChildren();
    location.replace(timer.next);
  }
  // Tabs share display deadlines only. The worker remains authoritative.
  if ('BroadcastChannel' in window) {
    const channel = new BroadcastChannel('vk-idle-' + timer.channel);
    channel.onmessage = ({data}) => {
      if (data.last < last || (data.last === last && data.end >= end)) return;
      last = data.last;
      end = data.end;
      check();
    };
    if (timer.renewed) channel.postMessage({last, end});
  }
  check();
  window.addEventListener('pageshow', check);
  document.addEventListener('visibilitychange', check);
})();
"""


def browser(agent):
    for signature, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                            ("FxiOS/", "Firefox"), ("Chrome/", "Chrome"), ("CriOS/", "Chrome"),
                            ("Safari/", "Safari")):
        if signature in agent:
            return name
    return "Browser"


def cookie(handler):
    jar = SimpleCookie()
    try:
        jar.load(handler.headers.get("Cookie",""))
    except CookieError:
        return ""
    return jar[COOKIE].value if COOKIE in jar else ""


def set_cookie(handler, token, ttl):
    # One header per response. Explicit sign-out or a password reset takes
    # precedence over the refresh scheduled when the form was opened.
    path = handler.server.ctx["prefix"] or "/"
    handler.console_cookie = (f"{COOKIE}={token}; Path={path}; Max-Age={ttl if token else 0}; "
                              "Secure; HttpOnly; SameSite=Strict")


def redirect(handler, who, destination, token=None, ttl=TTL):
    prefix = handler.server.ctx["prefix"]
    handler.send_response(303)
    handler.send_header("Location",prefix+destination)
    if token is not None:
        set_cookie(handler, token, ttl)
    handler.send_header("Cache-Control","no-store")
    handler.send_header("Content-Length","0")
    handler.end_headers()
    handler.audit(who,"console",303)


def navigation(handler):
    headers = handler.headers
    return (handler.command in ("GET", "POST")
            and headers.get("Sec-Fetch-Mode", "navigate") == "navigate"
            and headers.get("Sec-Fetch-Dest", "document") == "document"
            and headers.get("Sec-Fetch-Site", "none") in ("same-origin", "none")
            and not headers.get("Sec-Purpose") and not headers.get("Purpose"))


def checked_cookie(handler, who, *, navigate=False):
    """Empty for a signed-out browser, None if an error was already sent."""
    token = cookie(handler)
    if not token:
        return ""
    result = handler.approval_call(who, op="console-check", session=token,
                                   **({"navigate": True} if navigate else {}))
    if result is None:
        return None
    if result.get("signed_in") is not True:
        return ""
    display_zone.set(result.get("zone", "UTC"))
    if navigate:
        set_cookie(handler, token, result.get("remaining", TTL))
    handler.timer = result
    return token


def logout_csrf(ctx, who):
    return hmac.digest(ctx["page_token"].encode(), ("console/"+who).encode(), "sha256").hex()


def session_notice(handler, who, heading, message, destination, label, *, retry=False):
    """A new document breaks an external redirect chain without replaying a POST."""
    from .connections import STYLE
    url = escape(handler.server.ctx["prefix"] + destination)
    refresh = f'<meta http-equiv="refresh" content="0;url={url}">' if retry else ""
    body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{heading} · ValetKey</title>{refresh}<style>{STYLE}</style><body class="login">
<main><div class="login-brand">{BRAND}</div><section class="signin">
<h1>{heading}</h1><p>{message}</p><a class="button" href="{url}">{label}</a>
</section></main></body></html>"""
    handler.send_bytes(200, body.encode(), "text/html; charset=utf-8")
    handler.audit(who, "console", 200)


def gate(handler, who, path, query):
    """True when the response has been handled. Never replay an expired POST."""
    ctx = handler.server.ctx
    prefix = escape(ctx["prefix"])
    csrf = logout_csrf(ctx, who)
    params = parse_qs(query)
    next_page = params.get("next", ["inbox"])[0]
    destination = {"home": "/home", "settings": "/settings", "workloads": "/workloads", "sessions": "/sessions", "connections": "/connections"}.get(next_page, "/")
    if re.fullmatch(r"approve/[0-9a-f]{40}|access/r_[a-z2-7]{10}", next_page):
        destination = "/" + next_page
    if path in ("/login","/logout"):
        login_path = f'/login?next={destination[1:] or "inbox"}'
        login_url = prefix + login_path
        error = None
        challenge = ""
        if handler.command=="POST":
            form = handler.body(who,"console","application/x-www-form-urlencoded",24576)
            if form is None:
                return True
            if not hmac.compare_digest(form.get("token","").encode(),csrf.encode()):
                handler.deny(who,"console",403,"Reload sign-in and try again")
                return True
            if path=="/logout":
                result = handler.approval_call(who,op="console-logout",session=cookie(handler))
                if result is not None:
                    redirect(handler,who,"/login","")
                return True
            # A different tab may have finished signing in since this form opened.
            current = checked_cookie(handler, who)
            if current is None:
                return True
            if current:
                redirect(handler, who, destination)
                return True
            if "challenge" in form:
                challenge = form["challenge"]
                result = handler.approval_call(who, inline=True, op="console-login",
                                               challenge=challenge, code=form.get("code", ""),
                                               browser=browser(handler.headers.get("User-Agent", "")),
                                               **{k: form[k] for k in ("recovery", "response") if k in form})
            elif "password" in form:
                result = handler.approval_call(who, inline=True, op="console-password",
                                               password=form["password"])
            else:
                handler.deny(who, "console", 403, "Enter your password first.")
                return True
            if result is None:
                return True
            if isinstance(result, CodeError):
                error = result
                if error == CHALLENGE_EXPIRED or error.status == 429:
                    challenge = ""
            elif "challenge" in form:
                # Confirm that this browser returns the session before leaving sign-in.
                # Only the HttpOnly cookie carries the token. Both flags are UI hints.
                redirect(handler, who, login_path + "&finish=1", result["session"], result.get("ttl", TTL))
                return True
            else:
                challenge = result["challenge"]
        elif path!="/login" or handler.command!="GET":
            handler.deny(who,"console",405,"Method not allowed")
            return True
        else:
            current = checked_cookie(handler, who)
            if current is None:
                return True
            # A stale tab's automatic timeout must never start a navigation
            # that renews a still-active or newly signed-in session.
            if current:
                if "timeout" in params:
                    session_notice(handler, who, "Continue in ValetKey", "Your session is still active.",
                                   destination, "Continue")
                else:
                    redirect(handler, who, destination)
                return True
            # Embedded browsers can omit both the Strict cookie and Fetch Metadata.
            finish = params.get("finish") == ["1"]
            site = handler.headers.get("Sec-Fetch-Site")
            external = site == "cross-site" or (not site and destination.startswith(("/approve/", "/access/")))
            if (finish or (external and "timeout" not in params)) and "resume" not in params:
                retry = login_path + ("&finish=1" if finish else "") + "&resume=1"
                session_notice(handler, who, "Checking your session", "Continue if this page stays open.",
                               retry, "Continue", retry=True)
                return True
            if finish:
                session_notice(handler, who, "Session unavailable",
                               "Open the original link in your regular browser on this paired device. "
                               "Allow cookies for ValetKey and finish signing in there.",
                               destination, "Open original link")
                return True
        from .connections import STYLE
        from .settings_page import alternatives
        if challenge:
            heading = "Verify your sign-in"
            instructions = "<p>Enter the six-digit code for this device from your authenticator within two minutes.</p>"
            if not error and (result.get("options") or result.get("recovery")):
                instructions = "<p>Enter your six-digit code or choose another method below within two minutes.</p>"
            fields = f'<input type="hidden" name="challenge" value="{escape(challenge)}">' + code_field("login", error)
            button = "Verify and sign in"
        else:
            heading = "Session locked" if "locked" in params else "Sign in"
            instructions = ('<p role="status">Password changed. Sign in with your new password.</p>'
                            if "changed" in params else "")
            fields = ('<label for="password">Password</label>'
                      '<input id="password" name="password" type="password" autocomplete="current-password" required'
                      + (' aria-describedby="password-error">' if error else '>'))
            if error:
                fields += f'<p class="caution" id="password-error" role="alert">{escape(error)}</p>'
            button = "Continue"
        other = alternatives(login_url, csrf, challenge, result) if challenge and not error else ""
        restart = f'<a href="{login_url}">Start over</a>' if challenge else ""
        body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · ValetKey</title><style>{STYLE}</style><body class="login">
<main><div class="login-brand">{BRAND}</div><section class="signin">
<h1>{heading}</h1>
{instructions}
<p class="device">Approver device <strong>{escape(who)}</strong></p>
<form method="post" action="{login_url}">
<input type="hidden" name="token" value="{csrf}">
{fields}
<button type="submit">{button}</button></form>{other}</section>
{restart}</main>{DIGITS}</body></html>"""
        status = error.status if error else 200
        handler.send_bytes(status,body.encode(),"text/html; charset=utf-8")
        handler.audit(who,"console",status)
        return True
    navigate = navigation(handler)
    token = checked_cookie(handler, who, navigate=navigate)
    if token is None:
        return True
    if token:
        handler.console_session = token
        handler.console_csrf = csrf
        timer = handler.timer
        locked = timer.get("action") == "lock"
        target = (path[1:] or "inbox") if locked else "home"
        url = f"{prefix}/login?next={escape(target)}" + ("&amp;locked=1" if locked else "")
        channel = hmac.digest(ctx["page_token"].encode(), ("idle/"+token).encode(), "sha256").hex()
        handler.session_timer = (f'<span hidden data-seconds="{timer.get("remaining", TTL)}" '
                                 f'data-activity="{timer.get("last_activity", 0)}" data-channel="{channel}" '
                                 f'data-renewed="{1 if navigate else ""}" data-next="{url}&amp;timeout=1"></span>'
                                 f'<script>{TIMEOUT_SCRIPT}</script>')
        return False
    if handler.command=="GET":
        target = path[1:] if path.startswith(("/approve/", "/access/")) or path in ("/home", "/settings", "/workloads", "/sessions", "/connections") else "inbox"
        redirect(handler,who,"/login?next="+target)
    else:
        handler.deny(who,"console",403,"Sign in again. Your changes were not submitted.")
    return True


# Original Cormorant Garamond SemiBold outlines (SIL Open Font License).
# Each path is one letter, with optical spacing set in SVG units.
BRAND = (
    '<span class="brand"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 -74 336 104" role="img" aria-label="ValetKey" fill="currentColor">'
    '<path d="M66.6 -62.5Q66.9 -62.5 66.9 -61.9Q66.9 -61.3 66.6 -61.3Q63.1 -61.3 60.1 -58.6Q57.1 -55.9 55.2 -50.8L35.7 -0.1Q35.6 0.3 34.6 0.3Q33.7 0.3 33.5 -0.1L8.2 -54.2Q6.5 -57.8 4.7 -59.5Q2.9 -61.3 0.3 -61.3Q0 -61.3 0 -61.9Q0 -62.5 0.3 -62.5Q1.6 -62.5 2.5 -62.4Q3.3 -62.3 4.5 -62.3Q5.8 -62.2 7.9 -62.2Q12.7 -62.2 15.8 -62.3Q18.8 -62.3 20.9 -62.4Q22.9 -62.5 24.5 -62.5Q24.8 -62.5 24.8 -61.9Q24.8 -61.3 24.5 -61.3Q20.3 -61.3 18.9 -59.2Q17.4 -57.1 19.3 -53.2L38.6 -11.4L34.5 -4.5L52.5 -51.2Q54.2 -55.7 52.7 -58.5Q51.2 -61.3 46.1 -61.3Q45.8 -61.3 45.8 -61.9Q45.8 -62.5 46.1 -62.5Q48.8 -62.5 51.3 -62.4Q53.8 -62.2 57.8 -62.2Q60.6 -62.2 62.4 -62.4Q64.1 -62.5 66.6 -62.5Z"/>'
    '<path transform="translate(-6 0)" d="M91.7 0.6Q91.3 0.8 90.8 0.8Q89.2 0.8 87.6 -1.5Q86 -3.8 86 -8.2L86 -25.8Q86 -32.1 84.7 -34.9Q83.5 -37.7 80.8 -37.7Q78.3 -37.7 76.9 -36.3Q75.6 -34.8 75 -33Q74.4 -31.1 74.3 -29.8Q74 -27.3 72.7 -26Q71.5 -24.7 69.2 -24.7Q66.9 -24.7 65.9 -25.8Q64.9 -26.8 64.9 -28.2Q64.9 -30.4 66.9 -32.5Q69 -34.5 72.1 -36.1Q75.3 -37.7 78.7 -38.6Q82.1 -39.6 84.7 -39.6Q88.8 -39.6 91.4 -37Q94.1 -34.4 94.1 -28.8L94.1 -10.8Q94.1 -7.7 95.1 -6.1Q96.1 -4.5 98 -4.5Q99.6 -4.5 101.6 -5.4Q102.1 -5.6 102.3 -5Q102.5 -4.5 102 -4.3ZM72.9 0.7Q68.7 0.7 66.6 -1.3Q64.6 -3.3 64.6 -6.4Q64.6 -9.2 66.1 -10.9Q67.6 -12.7 70.3 -13.8Q73 -15 76.3 -16.2L87 -20.2L87.3 -18.7L80 -15.6Q78.8 -15.2 77.4 -14.4Q76 -13.7 75 -12.5Q74.1 -11.3 74.1 -9.3Q74.1 -6.9 75.7 -5.5Q77.3 -4 79.3 -4Q80.2 -4 81.1 -4.3Q82 -4.5 83.2 -5.3L88.6 -8.9L88.7 -7.4L81.6 -2.4Q79.3 -0.8 77.3 -0.1Q75.4 0.7 72.9 0.7Z"/>'
    '<path transform="translate(-9 0)" d="M107.7 0Q107.4 0 107.4 -0.6Q107.4 -1.2 107.7 -1.2Q111 -1.2 112.2 -2.6Q113.4 -4 113.4 -8.1L113.4 -59.2Q113.4 -62.7 112.8 -64.3Q112.2 -65.8 110.5 -65.8Q109.1 -65.8 106.4 -64.6Q106.1 -64.5 105.8 -65.1Q105.5 -65.7 105.7 -65.8L119.8 -72.4Q120 -72.5 120.2 -72.5Q120.6 -72.5 121.1 -72.1Q121.6 -71.7 121.6 -71.4L121.6 -8.1Q121.6 -4 122.8 -2.6Q123.9 -1.2 127.3 -1.2Q127.6 -1.2 127.6 -0.6Q127.6 0 127.3 0Q125.4 0 122.9 -0.1Q120.3 -0.2 117.5 -0.2Q114.7 -0.2 112.2 -0.1Q109.6 0 107.7 0Z"/>'
    '<path transform="translate(-14 0)" d="M155.4 1.2Q149.1 1.2 144.7 -1.5Q140.3 -4.2 138.1 -8.7Q135.8 -13.1 135.8 -18.1Q135.8 -24.1 138.7 -28.9Q141.6 -33.7 146.6 -36.6Q151.6 -39.5 157.9 -39.5Q163.8 -39.5 167.1 -36.7Q170.4 -33.9 170.4 -28Q170.4 -26.7 170.2 -25.9Q170 -25.1 169.3 -25.1L161.1 -25.1Q161.4 -30.9 159.8 -34.2Q158.1 -37.5 154.3 -37.5Q149.8 -37.5 147.3 -33.4Q144.7 -29.2 144.7 -22.3Q144.7 -16.5 146.5 -12.3Q148.3 -8 151.8 -5.6Q155.3 -3.2 160.4 -3.2Q163.5 -3.2 165.6 -4Q167.7 -4.9 170.1 -6.2Q170.3 -6.4 170.7 -6Q171 -5.6 170.8 -5.3Q167.2 -1.8 163.5 -0.3Q159.7 1.2 155.4 1.2ZM141.8 -25L141.7 -26.7L163.9 -27.1L163.9 -25.1Z"/>'
    '<path transform="translate(-18 0)" d="M194.4 1.2Q192.1 1.2 189.7 0.4Q187.3 -0.4 185.8 -2.3Q184.3 -4.2 184.3 -7.7L184.3 -30.3Q184.3 -32.5 183.8 -33.7Q183.3 -34.9 182.3 -35.4Q181.2 -35.8 179.2 -35.8Q178.8 -35.8 178.8 -36.6Q178.8 -37.4 179.2 -37.4Q183.8 -37.6 186.8 -39.6Q189.8 -41.7 190.9 -45.5Q191.1 -45.9 191.8 -45.9Q192.4 -45.9 192.4 -45.5L192.4 -11Q192.4 -6.9 194.5 -5.1Q196.6 -3.3 199.8 -3.3Q202.3 -3.3 204.3 -4.3Q206.3 -5.2 207.8 -6.3Q208.1 -6.5 208.4 -6Q208.8 -5.6 208.4 -5.3Q204.8 -1.9 201.5 -0.3Q198.3 1.2 194.4 1.2ZM205.3 -33.6Q201.3 -34.5 197.6 -34.9Q193.8 -35.2 189.6 -35.2L189.6 -37.6Q193.7 -37.6 197.5 -37.9Q201.3 -38.2 205.8 -38.6Q205.9 -38.6 206.2 -37.9Q206.4 -37.2 206.4 -36.2Q206.4 -35.3 206.1 -34.4Q205.8 -33.5 205.3 -33.6Z"/>'
    '<g fill="var(--logo-key)">'
    '<path transform="translate(-21 0)" d="M222.5 -8.1L222.5 -54.4Q222.5 -57.3 222 -58.8Q221.5 -60.2 219.9 -60.8Q218.2 -61.3 214.9 -61.3Q214.7 -61.3 214.7 -61.9Q214.7 -62.5 214.9 -62.5Q217.5 -62.5 220.6 -62.4Q223.7 -62.2 227.2 -62.2Q231 -62.2 234.1 -62.4Q237.2 -62.5 239.6 -62.5Q239.9 -62.5 239.9 -61.9Q239.9 -61.3 239.6 -61.3Q236.4 -61.3 234.8 -60.7Q233.2 -60.1 232.6 -58.6Q232 -57.1 232 -54.2L232 -8.1Q232 -5.2 232.6 -3.7Q233.1 -2.2 234.7 -1.7Q236.3 -1.2 239.6 -1.2Q240 -1.2 240 -0.6Q240 0 239.6 0Q237.1 0 234.1 -0.1Q231 -0.2 227.2 -0.2Q223.7 -0.2 220.5 -0.1Q217.3 0 214.8 0Q214.6 0 214.6 -0.6Q214.6 -1.2 214.8 -1.2Q218.1 -1.2 219.8 -1.7Q221.4 -2.2 222 -3.7Q222.5 -5.2 222.5 -8.1ZM248.5 -14.5L234 -33.5L241 -39.9L256 -20Q260.1 -14.4 263 -10.8Q265.9 -7.3 267.8 -5.3Q269.7 -3.2 271.2 -2.4Q272.7 -1.5 274.1 -1.4Q275.5 -1.2 277.2 -1.2Q277.5 -1.2 277.5 -0.6Q277.5 0 277.2 0Q272.8 0 270.1 0Q267.4 0 266 0Q264.7 0 263.8 0.1Q262.9 0.2 262.2 0.2Q260.8 0.2 259.9 -0.3Q258.9 -0.8 257.7 -2.3Q256.4 -3.8 254.3 -6.7Q252.1 -9.6 248.5 -14.5ZM225.9 -26.8L251.7 -53Q255.4 -56.7 254.6 -59Q253.8 -61.3 248.7 -61.3Q248.5 -61.3 248.5 -61.9Q248.5 -62.5 248.7 -62.5Q251.4 -62.5 254.1 -62.4Q256.8 -62.2 261.2 -62.2Q265.7 -62.2 268.3 -62.4Q270.9 -62.5 273.4 -62.5Q273.7 -62.5 273.7 -61.9Q273.7 -61.3 273.4 -61.3Q269.1 -61.3 263.9 -59Q258.7 -56.7 254.2 -52.4L228.6 -26.6Z"/>'
    '<path transform="translate(-26 0)" d="M299.8 1.2Q293.5 1.2 289.1 -1.5Q284.7 -4.2 282.4 -8.7Q280.2 -13.1 280.2 -18.1Q280.2 -24.1 283.1 -28.9Q286 -33.7 291 -36.6Q296 -39.5 302.3 -39.5Q308.2 -39.5 311.5 -36.7Q314.8 -33.9 314.8 -28Q314.8 -26.7 314.6 -25.9Q314.4 -25.1 313.7 -25.1L305.5 -25.1Q305.8 -30.9 304.1 -34.2Q302.5 -37.5 298.7 -37.5Q294.2 -37.5 291.6 -33.4Q289.1 -29.2 289.1 -22.3Q289.1 -16.5 290.9 -12.3Q292.7 -8 296.2 -5.6Q299.7 -3.2 304.8 -3.2Q307.9 -3.2 310 -4Q312.1 -4.9 314.5 -6.2Q314.7 -6.4 315 -6Q315.4 -5.6 315.2 -5.3Q311.6 -1.8 307.8 -0.3Q304.1 1.2 299.8 1.2ZM286.2 -25L286.1 -26.7L308.3 -27.1L308.3 -25.1Z"/>'
    '<path transform="translate(-29 0)" d="M364.1 -38.6Q364.3 -38.6 364.3 -38Q364.3 -37.4 364.1 -37.4Q361 -37.4 358.9 -34.9Q356.7 -32.4 355 -27.7L343.5 2.8Q339.9 12.4 336.6 17.9Q333.2 23.5 329.8 25.8Q326.3 28.1 322.4 28.1Q319.7 28.1 318.1 26.9Q316.5 25.8 316.5 23.5Q316.5 21.5 317.8 20.4Q319.1 19.4 320.8 19.4Q322.5 19.4 323.6 20.1Q324.6 20.7 325.6 21.4Q326.5 22 328.1 22Q330.6 22 332.7 19.9Q334.7 17.7 337.1 12.6Q339.5 7.5 342.8 -1.3L342.5 3.3L326 -30.3Q323.8 -34.7 322.6 -36Q321.3 -37.4 319.4 -37.4Q319.2 -37.4 319.2 -38Q319.2 -38.6 319.4 -38.6Q321.3 -38.6 323.4 -38.5Q325.4 -38.4 327.3 -38.4Q330.8 -38.4 333.5 -38.5Q336.1 -38.6 338.2 -38.6Q338.5 -38.6 338.5 -38Q338.5 -37.4 338.2 -37.4Q334.8 -37.4 333.6 -36.6Q332.3 -35.8 333.5 -33.5L346.5 -6.8L343.4 -1.5L352.5 -27.7Q354.1 -32.5 352.6 -35Q351.1 -37.4 346.6 -37.4Q346.4 -37.4 346.4 -38Q346.4 -38.6 346.6 -38.6Q349 -38.6 351.2 -38.5Q353.3 -38.4 356.7 -38.4Q359 -38.4 360.5 -38.5Q362 -38.6 364.1 -38.6Z"/>'
    '</g></svg></span>'
)


def code_field(name, error=None):
    description = ' aria-describedby="code-error"' if error else ''
    hint = f'<p class="caution" id="code-error" role="alert">{escape(error)}</p>' if error else ''
    return (f'<div class="otp"><label for="code-{name}">Authenticator code</label>'
            f'<input id="code-{name}" name="code" class="code" type="password" inputmode="numeric" '
            f'pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required{description}>{hint}</div>')


def header(prefix, active, csrf=""):
    links = "".join(f'<a href="{prefix}/{slug}"'+(' aria-current="page"' if active==slug else '')+f'>{label}</a>'
                    for slug,label in (("home","Home"),("","Requests"),("connections","Connections"),("sessions","Sessions")))
    exit_form = (f'<form method="post" action="{prefix}/logout"><input type="hidden" name="token" value="{csrf}">'
                 '<button>Sign out</button></form>' if csrf else f'<a class="login-link" href="{prefix}/login?next=inbox">Sign in</a>')
    selected = ' aria-current="page"' if active == "settings" else ''
    settings = f'<a class="settings-link" href="{prefix}/settings"{selected}>Settings</a>' if csrf else ""
    return f'<header class="top"><div>{BRAND}<nav aria-label="Owner pages">{links}</nav>{settings}{exit_form}</div></header>'

THEME = """
  :root { color-scheme: light dark; --gap: 16px; --field: #fff; --fg: #1d1d1f; --bg: #f5f5f7; --card: #fff; --muted: #6e6e73;
          --line: #d2d2d7; --accent: #fbc94a; --warn: #9a5b00; --ok: #1a7f37;
          --warn-bg: #fdf3e1; --ok-bg: #e6f4ea; --bad: #b42318; --logo-key: #c98a00; --key-bg: #fff5cf; --focus: #1d1d1f;
          --accent-line: #b07d00; --field-focus: #b07d00; --field-off: #e3e3e8; }
  @media (prefers-color-scheme: dark) {
    :root { --fg: #f5f5f7; --bg: #1c1c1e; --card: #2c2c2e; --muted: #a1a1a6; --line: #48484a;
            --warn: #f0b04a; --ok: #4ac26b; --warn-bg: #3a2e1a; --ok-bg: #1d3324; --bad: #ff8a80; --logo-key: #fbc94a; --key-bg: #3b3212; --focus: #fbc94a; --field: #ebebf0;
            --accent-line: #48484a; --field-focus: #fbc94a; --field-off: #ebebf0; }
  }
:root{--page-width:1180px;--page-gutter:4vw;--soft:var(--key-bg);--on-accent:#1d1d1f;--night:#1d1d1f;
--face:"Avenir Next",Avenir,"Segoe UI",system-ui,sans-serif;--display:Charter,"Bitstream Charter",Cambria,Georgia,serif}
body{margin:0;background:var(--bg);color:var(--fg);font:1rem/1.55 var(--face);overflow-wrap:anywhere;accent-color:var(--fg)}
::selection{color:var(--on-accent);background:var(--accent)}
a{color:var(--fg);text-underline-offset:.22em}
h1,h2{font-family:var(--display);font-weight:500;letter-spacing:-.032em;line-height:1.12}
h1{font-size:clamp(2rem,4vw,2.85rem);margin:1.2rem 0 .85rem}
h2{font-size:1.55rem}
small,.muted,.meta{color:var(--muted);font-size:.875rem}
:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
button,select,input:not([type=hidden]):not([type=checkbox]){min-height:44px}
button,a.button{cursor:pointer;color:var(--on-accent);background:var(--accent);border-radius:8px;font-weight:650}
.signin a.button{display:flex;align-items:center;justify-content:center;min-height:50px;padding:8px 14px;text-align:center;text-decoration:none}
button.secondary,button.quiet{color:var(--fg);background:var(--soft)}
button.danger{background:transparent;border:1px solid currentColor;color:var(--bad)}
button:disabled{opacity:.65;cursor:default}
input:not([type=checkbox]):not([type=hidden]),select,textarea{background-color:var(--field);color:#1d1d1f;color-scheme:light;border-color:#85858b}
header.top{background:var(--card);color:var(--fg);position:static;border-bottom:1px solid var(--line);padding:0}
header.top>div{box-sizing:border-box;max-width:var(--page-width);margin:auto;display:flex;align-items:center;gap:2.5rem;padding:12px var(--page-gutter)}
.brand{display:block;width:max-content;color:var(--fg);flex:none}
.brand svg{display:block;width:auto;height:34px;min-width:0}
.login-brand .brand{margin:auto}
.login-brand .brand svg{height:44px}
.top nav{display:flex;flex-wrap:wrap;gap:clamp(12px,3vw,32px)}
.top nav a,.top form button{display:inline-flex;align-items:center;box-sizing:border-box;background:transparent;color:var(--muted);border:0;border-radius:0;
padding:0;min-height:44px;font:550 .925rem/1.2 var(--face);text-decoration:none}
.top nav a[aria-current],.top nav a:hover,.top form button:hover{color:var(--fg);background:transparent;box-shadow:inset 0 -3px var(--accent)}
.top .login-link{margin-left:auto;color:var(--fg);white-space:nowrap;display:flex;align-items:center;min-height:44px;font-weight:600;font-size:.925rem}
.top .settings-link{margin-left:auto;display:flex;align-items:center;min-height:44px;font:550 .925rem var(--face);text-decoration:none;white-space:nowrap}
.top .settings-link:hover,.top .settings-link[aria-current]{box-shadow:inset 0 -3px var(--accent)}
.top .settings-link+form{margin-left:0}
.top form{padding:0;margin:0 0 0 auto;border:0}
.top form button{color:var(--fg);margin:0;white-space:nowrap}
.top :focus-visible{outline-color:var(--focus)}
html{scroll-padding-top:16px}
@media(max-width:870px){
:root{--page-gutter:16px}
header.top>div{display:grid;grid-template-columns:1fr auto auto;gap:4px 12px;padding:8px var(--page-gutter) 0}
.top .brand svg{height:30px}
.top nav{grid-column:1/-1;grid-row:2;display:grid;grid-template-columns:.8fr 1fr 1.35fr 1fr;gap:0}
.top nav a{font-size:clamp(.78rem,3.5vw,.94rem);justify-content:center;font-weight:600}
.top .settings-link{grid-column:2;grid-row:1}
.top form,.top .login-link{grid-column:3;grid-row:1}

}
select{appearance:none;-webkit-appearance:none;padding-right:40px!important;
background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath d='M3 6l5 5 5-5' fill='none' stroke='%23494950' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E");
background-repeat:no-repeat;background-position:right 14px center;background-size:16px;cursor:pointer}
@media(forced-colors:active){select{appearance:auto;background-image:none}}
.otp{min-width:0;text-align:left}
.otp label{display:block;margin:0 0 8px}
.code-boxes{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:clamp(4px,1.5vw,8px);width:100%}
.code-boxes input[type=password]{box-sizing:border-box;width:100%;min-width:0;min-height:48px;margin:0;padding:0;
border-radius:8px;border:1px solid #85858b;text-align:center;font:600 1.3rem/1 var(--face);font-variant-numeric:tabular-nums}
.code-boxes input:focus{border-color:var(--field-focus);outline:2px solid var(--field-focus);outline-offset:1px}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
"""


# The original input is the no-script fallback and the only submitted field.
DIGITS = r"""<script>
  // An authenticator code field becomes six one-digit boxes. Typing moves to the next box,
  // Backspace to the previous one; a pasted or autofilled code fills every box. Only the entry approval form auto-submits.
  // The digits are copied into the original field, which stays the one that is sent.
  Array.prototype.forEach.call(document.querySelectorAll('input.code'), function (code) {
    var n = 6, boxes = [], group = document.createElement('div');
    group.className = 'code-boxes';
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Authenticator code');
    if (code.getAttribute('aria-describedby')) group.setAttribute('aria-describedby', code.getAttribute('aria-describedby'));
    function focusAt(i) { var b = boxes[Math.max(0, Math.min(n - 1, i))]; b.focus(); b.select(); }
    function write(i, raw) {
      var d = raw.replace(/\D/g, ''), start = d.length >= n ? 0 : i, k;
      if (d.length > n - start) { boxes[i].value = code.value.charAt(i).trim(); return; }
      if (raw !== '' && !d) { boxes[i].value = code.value.charAt(i).trim(); return; }
      if (d.length === 1 && boxes[i].value.length > 1) boxes[i].value = d;
      if (!d) boxes[i].value = '';
      for (k = 0; k < d.length && start + k < n; k++) boxes[start + k].value = d.charAt(k);
      code.value = boxes.map(function (b) { return b.value || ' '; }).join('');
      if (!d) return;
      focusAt(start + d.length);
      if (code.id === 'code' && /^\d{6}$/.test(code.value) && code.form.requestSubmit) code.form.requestSubmit();
    }
    for (var i = 0; i < n; i++) (function (i) {
      var b = document.createElement('input');
      b.type = 'password'; b.className = 'code-digit'; b.inputMode = 'numeric'; b.maxLength = i === 0 ? 6 : 1;
      b.id = code.id + '-digit-' + i; b.required = true; b.pattern = '[0-9]';
      b.autocomplete = i === 0 ? 'one-time-code' : 'off';
      b.setAttribute('aria-label', 'Digit ' + (i + 1));
      b.addEventListener('input', function () { write(i, b.value); });
      b.addEventListener('focus', function () { b.select(); });
      b.addEventListener('paste', function (e) { e.preventDefault(); write(i, e.clipboardData.getData('text')); });
      b.addEventListener('keydown', function (e) {
        if (e.key === 'Backspace') {
          e.preventDefault();
          if (b.value) write(i, ''); else if (i > 0) { write(i - 1, ''); focusAt(i - 1); }
        } else if (e.key === 'ArrowLeft' && i > 0) { e.preventDefault(); focusAt(i - 1); }
        else if (e.key === 'ArrowRight' && i < n - 1) { e.preventDefault(); focusAt(i + 1); }
      });
      boxes.push(b);
      group.appendChild(b);
    })(i);
    code.type = 'hidden';
    code.value = '';
    code.parentNode.insertBefore(group, code);
    var label = code.parentNode.querySelector('label[for="' + code.id + '"]');
    if (label) label.htmlFor = boxes[0].id;
    // With a mouse or trackpad the cursor waits in the first box, so the code can be typed at once.
    // Not on a touch screen: its keyboard would cover the request before it is read.
    // After a wrong or used code the owner types again at once, on any screen.
    var focusOnDesktop = code.id === 'code' || document.body.classList.contains('login');
    if ((focusOnDesktop && window.matchMedia('(hover: hover) and (pointer: fine)').matches) ||
        document.getElementById('code-error'))
      boxes[0].focus({ preventScroll: true });
  });
</script>"""
