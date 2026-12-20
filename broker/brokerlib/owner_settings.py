"""Owner settings stored by the approval worker, scoped to one paired machine."""
import hashlib
import re
import secrets
import unicodedata
from functools import lru_cache
from zoneinfo import available_timezones

from . import passkeys
from .approvals import DEFAULT_IDLE_MINUTES, Refused

MINUTES = (1, 5, 10, 15, 30)
BROWSERS = ("Edge", "Firefox", "Chrome", "Safari", "Opera", "Browser")


@lru_cache(maxsize=1)
def zones():
    return sorted({"UTC"} | {z for z in available_timezones() if "/" in z and not z.startswith(("posix/", "right/"))})


def record_login(store, key, ticket, browser, now):
    if browser not in BROWSERS:
        browser = "Browser"
    store.db.execute("""INSERT INTO console_device(name,stable,pairing,browser,first_login,minutes)
        VALUES(?,?,?,?,?,?) ON CONFLICT(name,stable) DO UPDATE SET browser=excluded.browser,
        first_login=CASE WHEN pairing=excluded.pairing THEN first_login ELSE excluded.first_login END,
        pairing=excluded.pairing""", (*key, ticket, browser, now, DEFAULT_IDLE_MINUTES))
    return device(store, key, ticket)


def device(store, key, ticket):
    return store.db.execute("SELECT * FROM console_device WHERE name=? AND stable=? AND pairing=?",
                            (*key, ticket)).fetchone()


def consume_recovery(store, key, ticket, value):
    digest = hashlib.sha256(value.strip().replace("-", "").lower().encode()).digest()
    used = store.db.execute("""UPDATE console_device SET recovery=NULL WHERE name=? AND stable=?
        AND pairing=? AND recovery=?""", (*key, ticket, digest))
    if not used.rowcount:
        raise Refused(403, "Invalid or already used recovery code. Start again.")


def overview(store, key, row, now, owners):
    devices = []
    for d in store.db.execute("""SELECT d.* FROM console_device d JOIN owner o
            ON d.name=o.name AND d.pairing=o.active ORDER BY first_login DESC LIMIT 100"""):
        other = (d["name"], d["stable"])
        session = store.console_sessions.get(other)
        active = bool(session and d["name"] in owners and session[2] == d["pairing"]
                      and 0 <= now-session[1] < session[3])
        devices.append(dict(name=d["name"], browser=d["browser"], first=d["first_login"],
                            current=key == other, active=active))
    return dict(minutes=row["minutes"], action=row["action"], zone=row["zone"],
                recovery=bool(row["recovery"]), passkey=bool(row["credential"]),
                supported=passkeys.Fido2Server is not None, devices=devices)


def handle(store, key, ticket, msg, now, conf):
    from .console import _check_password, set_password
    host = conf.tailnet_name
    row = device(store, key, ticket)
    form = msg.get("form", {})
    action = form.get("action", "")
    if not row:
        raise Refused(403, "Sign in again.")
    where = " WHERE name=? AND stable=? AND pairing=?"
    args = (*key, ticket)
    if action == "view":
        return overview(store, key, row, now, conf.owner_nodes)
    if action == "preferences":
        minutes, mode, zone = (form.get(k) for k in ("minutes", "mode", "zone"))
        if minutes not in map(str, MINUTES) or mode not in ("lock", "logout") or zone not in zones():
            raise Refused(400, "Choose a listed timeout, action and time zone.")
        store.db.execute("UPDATE console_device SET minutes=?,action=?,zone=?" + where,
                         (int(minutes), mode, zone, *args))
        # Only shorten an existing grant. A longer timeout starts at the next login.
        digest, last_activity, pairing, ttl = store.console_sessions[key]
        store.console_sessions[key] = (digest, last_activity, pairing, min(ttl, int(minutes)*60))
        return {}
    if action == "signout-others":
        for items in (store.console_sessions, store.console_challenges):
            for other in list(items):
                if other != key:
                    del items[other]
        return {}
    if action == "register":
        if row["credential"]:
            raise Refused(409, "Remove the existing passkey first.")
        binding = store.console_sessions[key][0]
        credential = passkeys.finish(store, key, binding, host, form.get("response", ""))
        store.db.execute("UPDATE console_device SET credential=?" + where, (credential, *args))
        return {}
    if action not in ("password", "recover", "pair", "enroll", "remove-passkey"):
        raise Refused(400, "Unknown settings action.")
    _check_password(store, form.get("current", ""), now)
    if action == "password":
        new = unicodedata.normalize("NFC", form.get("new", ""))
        if new != unicodedata.normalize("NFC", form.get("confirm", "")):
            raise Refused(400, "The new passwords do not match.")
        if new == unicodedata.normalize("NFC", form["current"]):
            raise Refused(400, "Choose a different password.")
        return set_password(store, new)
    if action == "pair":
        return {"ticket": store.open_pairing(key[0])}
    if action == "recover":
        code = secrets.token_hex(16)
        store.db.execute("UPDATE console_device SET recovery=?" + where,
                         (hashlib.sha256(code.encode()).digest(), *args))
        return {"code": "-".join(re.findall(".{4}", code))}
    if action == "enroll":
        if row["credential"]:
            raise Refused(409, "Remove the existing passkey first.")
        return {"options": passkeys.begin(store, key, store.console_sessions[key][0], host)}
    store.db.execute("UPDATE console_device SET credential=NULL" + where, args)
    store.ceremonies.pop((key, True), None)
    store.ceremonies.pop((key, False), None)
    return {}
