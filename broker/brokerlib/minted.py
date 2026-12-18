"""Short-lived tokens the broker fetches itself, for routes whose stored item is not sent as it is.

Three kinds, named in a route's `auth`:

  client-credentials:<token URL>[?scope=…&audience=…&resource=…]
      The item holds "<client ID>:<client secret>". The broker exchanges them at the token URL
      (OAuth 2.0 client credentials, RFC 6749 section 4.4) for an access token.
  google:<scope>[,<scope>…]
      The item's notes hold a Google service account's JSON key file. The broker signs a
      short-lived assertion with its private key and exchanges it at Google for an access token.
  github-app:<app or client ID>/<installation ID>
      The item's notes hold a GitHub App's private key (PEM). The broker signs a short-lived
      assertion and exchanges it at GitHub for an installation token.

In each case the caller's requests carry "Authorization: Bearer <token>". The stored item goes
only to the token service, never to the route's upstream and never to the caller. Like an AWS
route (sigv4.py), this cannot go through fnox, which only swaps fixed values.
"""
import base64
import datetime
import hashlib
import json
import re
import threading
import time
import urllib.parse

HOST = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
CLIENT_RE = re.compile(rf"client-credentials:(https://{HOST}(?:/[A-Za-z0-9._~/-]*)?)(?:\?([A-Za-z0-9._~%+=&:/-]*))?")
GOOGLE_RE = re.compile(r"google:([A-Za-z0-9._:/-]{1,200}(?:,[A-Za-z0-9._:/-]{1,200}){0,15})")
GITHUB_RE = re.compile(r"github-app:([A-Za-z0-9]{1,40})/([0-9]{1,20})")
EXTRAS = ("scope", "audience", "resource")  # what a client-credentials route may add to the form
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
# Where an agent may propose to send each kind's tokens. The owner can write any upstream.
PROPOSED_HOSTS = {"google": r"[a-z0-9-]+\.googleapis\.com", "github-app": r"api\.github\.com"}
# Services that hand out credentials or stored secrets in their replies: the owner's to add.
NOT_PROPOSED = ("iamcredentials.googleapis.com", "iam.googleapis.com", "sts.googleapis.com",
                "secretmanager.googleapis.com")
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
RSA_OID = bytes.fromhex("2a864886f70d010101")


class Refused(Exception):
    """The token service gave no token. `code` is its own short reason, or its HTTP status."""
    def __init__(self, code, bad_key=False):
        super().__init__(code)
        self.code, self.bad_key = code, bad_key


def scope(auth):
    """(kind, details…) for a route whose token the broker fetches, else None."""
    if not isinstance(auth, str):
        return None
    m = CLIENT_RE.fullmatch(auth)
    if m:
        try:
            extra = urllib.parse.parse_qsl(m.group(2) or "", keep_blank_values=True, strict_parsing=bool(m.group(2)))
        except ValueError:
            return None
        if any(k not in EXTRAS for k, _ in extra) or len({k for k, _ in extra}) != len(extra) or "//" in m.group(1)[8:]:
            return None
        return ("client-credentials", m.group(1), tuple(extra))
    m = GOOGLE_RE.fullmatch(auth)
    if m:
        return ("google", tuple(m.group(1).split(",")))
    m = GITHUB_RE.fullmatch(auth)
    return ("github-app", *m.groups()) if m else None


def in_notes(auth):
    """True when the kind's stored item has several lines, so it is kept in the item's notes."""
    kind = scope(auth)
    return bool(kind) and kind[0] in ("google", "github-app")


def item_ref(auth, item):
    """The route's item as the vault is asked for it: a key file is read from the item's notes."""
    return item + "/notes" if in_notes(auth) and isinstance(item, str) and not item.endswith("/notes") else item


def may_propose(auth, upstream):
    """An agent's proposal sends a kind's tokens only to that kind's own service."""
    kind, host = scope(auth)[0], urllib.parse.urlsplit(upstream).hostname or ""
    return host not in NOT_PROPOSED and re.fullmatch(PROPOSED_HOSTS.get(kind, ".+"), host) is not None


def label(auth):
    """How such a route gets its token, in words for the owner."""
    kind = scope(auth)
    if kind[0] == "client-credentials":
        more = "".join(f", {k} {v}" for k, v in kind[2])
        return (f"Bearer token the broker fetches from {kind[1]} with the stored client ID and secret{more}; "
                "the stored secret goes to that address only")
    if kind[0] == "google":
        return ("Bearer token the broker fetches from Google as the stored service account, for "
                + ", ".join(kind[1]) + "; the key file itself is never sent")
    return (f"Bearer token the broker fetches from GitHub for installation {kind[2]} of the app {kind[1]}; "
            "the app's private key itself is never sent")


# --- RS256, with the standard library only ---

def _der(data, i=0):
    """(tag, content, index after it) of the DER item at i."""
    tag, n, i = data[i], data[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(data[i:i + k], "big"), i + k
    if i + n > len(data):
        raise ValueError("truncated key")
    return tag, data[i:i + n], i + n


def _items(data):
    out, i = [], 0
    while i < len(data):
        tag, content, i = _der(data, i)
        out.append(content)
    return out


def rsa_key(pem):
    """(n, e, d) of an RSA private key in PEM: "BEGIN PRIVATE KEY" (PKCS#8) or "BEGIN RSA PRIVATE
    KEY" (PKCS#1). ValueError for anything else."""
    m = re.search(r"-----BEGIN (RSA )?PRIVATE KEY-----(.+?)-----END (?:RSA )?PRIVATE KEY-----", pem or "", re.S)
    if not m:
        raise ValueError("not a PEM private key")
    try:
        parts = _items(_der(base64.b64decode("".join(m.group(2).split()), validate=True))[1])
        if not m.group(1):  # PKCS#8: version, algorithm, then the PKCS#1 key inside an octet string
            if RSA_OID not in parts[1]:
                raise ValueError("not an RSA key")
            parts = _items(_der(parts[2])[1])
        n, e, d = (int.from_bytes(parts[k], "big") for k in (1, 2, 3))
    except (IndexError, ValueError) as exc:
        raise ValueError("not an RSA private key") from exc
    if n.bit_length() < 2048 or d <= 0:
        raise ValueError("RSA key too short")
    return n, e, d


def rs256(key, message):
    """PKCS#1 v1.5 signature with SHA-256.
    shortcut: plain modular exponentiation, not constant-time; the broker signs its own short
    assertions a few times an hour, and no caller chooses or times them. Upgrade to a crypto
    library if a route ever signs caller-chosen data."""
    n, e, d = key
    size = (n.bit_length() + 7) // 8
    digest = SHA256_PREFIX + hashlib.sha256(message).digest()
    padded = int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")
    signature = pow(padded, d, n)
    if pow(signature, e, n) != padded:  # a wrong result must never leave: it can reveal the key
        raise ValueError("signature check failed")
    return signature.to_bytes(size, "big")


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwt(key, claims):
    head = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = head + "." + _b64(json.dumps(claims, separators=(",", ":")).encode())
    return body + "." + _b64(rs256(key, body.encode()))


# --- asking for the token ---

def _post(connect, url, headers, body):
    """(status, parsed JSON object or {}) of a POST to a token service."""
    parts = urllib.parse.urlsplit(url)
    conn = connect(parts.hostname)
    try:
        conn.request("POST", parts.path or "/", body, {**headers, "Accept": "application/json",
                                                         "User-Agent": "valetkey-broker"})
        resp = conn.getresponse()
        raw = resp.read(1 << 16)
    finally:
        conn.close()
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = {}
    return resp.status, doc if isinstance(doc, dict) else {}


def _reason(status, doc):
    code = doc.get("error") if isinstance(doc.get("error"), str) else doc.get("message")
    return re.sub(r"[^A-Za-z0-9_. -]", "", str(code or status))[:60]


def mint(auth, value, connect, now=None, *, github=None):
    """(token, when it ends) for a route. `value` is the stored item and `connect(host)` opens
    the HTTPS connection to the token service. Raises ValueError for a stored value that is not
    what the kind needs, Refused, or OSError."""
    now = int(time.time() if now is None else now)
    kind = scope(auth)
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    if kind[0] == "client-credentials":
        client, sep, secret = (value or "").strip().partition(":")
        if not client or not secret or any(c.isspace() for c in client + secret):
            raise ValueError("not <client ID>:<client secret>")
        pair = urllib.parse.quote(client, safe="") + ":" + urllib.parse.quote(secret, safe="")
        status, doc = _post(connect, kind[1], {**form, "Authorization": "Basic " + base64.b64encode(pair.encode()).decode()},
                            urllib.parse.urlencode([("grant_type", "client_credentials"), *kind[2]]).encode())
        bad = status in (400, 401) and doc.get("error") in ("invalid_client", "unauthorized_client", "invalid_grant")
    elif kind[0] == "google":
        try:
            info = json.loads(value or "")
            email, key = info["client_email"], rsa_key(info["private_key"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError("not a service account key file") from exc
        if not isinstance(email, str):
            raise ValueError("not a service account key file")
        assertion = jwt(key, {"iss": email, "scope": " ".join(kind[1]), "aud": GOOGLE_TOKEN,
                              "iat": now, "exp": now + 3600})
        status, doc = _post(connect, GOOGLE_TOKEN, form, urllib.parse.urlencode({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}).encode())
        bad = status in (400, 401) and doc.get("error") in ("invalid_grant", "invalid_client")
    else:
        assertion = jwt(rsa_key(value), {"iss": kind[1], "iat": now - 60, "exp": now + 540})
        status, doc = _post(connect, f"https://api.github.com/app/installations/{kind[2]}/access_tokens",
                            {"Authorization": "Bearer " + assertion, "X-GitHub-Api-Version": "2022-11-28",
                             "Content-Type": "application/json"}, json.dumps(github).encode() if github else b"")
        bad = status == 401
        doc = dict(doc, access_token=doc.get("token"))
        try:
            ends = datetime.datetime.fromisoformat(str(doc.get("expires_at")).replace("Z", "+00:00")).timestamp()
            doc["expires_in"] = ends - now
        except ValueError:
            pass
    token, lasts = doc.get("access_token"), doc.get("expires_in", 3600)
    if status not in (200, 201) or not isinstance(token, str) or not token or any(c.isspace() for c in token):
        raise Refused(_reason(status, doc), bad)
    if doc.get("token_type", "Bearer").lower() != "bearer":
        raise Refused("token type not Bearer")
    lasts = lasts if isinstance(lasts, (int, float)) and not isinstance(lasts, bool) and lasts > 0 else 3600
    return token, now + min(lasts, 86400)


class Tokens:
    """Each route's token, asked for again five minutes before it ends, or at once when the
    route or its stored item changes."""
    def __init__(self, connect, now=time.time):
        self.connect, self.now, self.known, self.lock = connect, now, {}, threading.Lock()

    def token(self, name, auth, value, *, github=None):
        if github:
            name = (name, json.dumps(github, sort_keys=True))
        with self.lock:  # one request asks; the others wait and find the answer
            key, got = self.known.get(name, (None, None))
            # compared by digest: the stored key file is not kept a second time in memory
            mark = (auth, hashlib.sha256((value or "").encode()).digest())
            if key != mark or got[1] - self.now() < min(300, (got[1] - got[2]) / 2):
                now = self.now()
                got = (*mint(auth, value, self.connect, now, github=github), now)
                self.known[name] = (mark, got)
            return got[0]
