"""AWS Signature Version 4, for routes whose auth is "sigv4:<region>/<service>@<role ARN>".

AWS takes no fixed key in a header: every request carries a signature made with the secret
access key. So the broker signs the request itself and sends it straight to AWS; fnox's
placeholder swap cannot do that. The caller never holds any part of the key.

The stored item is an IAM user's "<access key ID>:<secret access key>", one value so both parts
rotate together. It is used for one thing only: asking AWS for the route's role. The caller's
requests are signed with that role's temporary credentials, never with the stored key. A request
signed with a user's key can ask AWS for credentials of its own, and no policy can stop that; a
request signed with a role's cannot.

Storage that speaks S3's protocol outside AWS (Cloudflare R2, Backblaze B2, MinIO and others)
has no roles. For those the auth is "sigv4-key:<region>/<service>" and each request is signed
with the stored key itself. A signature holds for one host only, and `key_problem` refuses that
form for any AWS address, so no route signs for AWS with a user's key.
"""
import datetime
import hashlib
import hmac
import re
import threading
import time
import urllib.parse

AUTH_RE = re.compile(r"sigv4:([a-z0-9-]{1,32})/([a-z0-9-]{1,64})"
                     r"@(arn:aws[a-z-]{0,16}:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128})")
KEY_RE = re.compile(r"([A-Z0-9]{16,128}):([A-Za-z0-9/+=]{16,256})")
OWN_KEY_AUTH_RE = re.compile(r"sigv4-key:([a-z0-9-]{1,32})/([a-z0-9-]{1,64})")
OWN_KEY_RE = re.compile(r"([A-Za-z0-9_.-]{3,128}):([A-Za-z0-9/+=_.-]{8,256})")  # other services' keys are looser
AWS_HOST_RE = re.compile(r"(?:^|\.)(?:amazonaws\.com(?:\.cn)?|aws)$")
# Services that hand out credentials or stored secrets in their replies. An agent cannot propose
# a route to one; the owner can still write it in routes.toml.
NOT_PROPOSED = {"sts", "iam", "secretsmanager"}
# Set here, never taken from the caller.
OWN = {"authorization", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256"}


# AWS's answers that mean the stored key itself is wrong, withdrawn or expired.
BAD_KEY = {"InvalidClientTokenId", "SignatureDoesNotMatch", "AuthFailure", "InvalidAccessKeyId",
           "UnrecognizedClientException", "IncompleteSignature", "ExpiredToken"}


class Refused(Exception):
    """AWS did not give the role. `code` is AWS's own error code, or "" if it gave none."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.bad_key = code in BAD_KEY


def scope(auth):
    """(region, service) for a SigV4 route's auth, else None."""
    m = (AUTH_RE.fullmatch(auth) or OWN_KEY_AUTH_RE.fullmatch(auth)) if isinstance(auth, str) else None
    return m.groups()[:2] if m else None


def role(auth):
    """The role a SigV4 route's requests are signed as; None for one signed with the stored key."""
    m = AUTH_RE.fullmatch(auth) if isinstance(auth, str) else None
    return m.group(3) if m else None


def key_problem(auth, upstream):
    """Why this route may not sign with its stored key itself, or None."""
    host = (urllib.parse.urlsplit(upstream).hostname or "") if isinstance(upstream, str) else ""
    if isinstance(auth, str) and OWN_KEY_AUTH_RE.fullmatch(auth) and AWS_HOST_RE.search(host):
        return "an AWS address takes a role: use sigv4:<region>/<service>@<role ARN>"
    return None


def assume_role(auth, value, connect, name="route", now=None):
    """(access key ID, secret access key, session token, when they end) for the route's role.

    `value` is the stored user key and `connect(host)` opens the HTTPS connection to AWS's
    token service in the route's region. Raises Refused, ValueError for a stored value that is
    no key, or OSError.
    """
    region, user = scope(auth)[0], split_key(value)
    if not user:
        raise ValueError("not an AWS key")
    # shortcut: AWS's China regions use another address (amazonaws.com.cn); add it when one is needed
    host = f"sts.{region}.amazonaws.com"
    body = urllib.parse.urlencode({
        "Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": role(auth), "DurationSeconds": "3600",
        "RoleSessionName": "valetkey-" + re.sub(r"[^A-Za-z0-9_=,.@-]", "-", name)[:48]}).encode()
    target, headers = sign("POST", host, "/", "", {"Content-Type": "application/x-www-form-urlencoded"},
                           body, *user, region, "sts", now=now)
    conn = connect(host)
    try:
        conn.request("POST", target, body, headers)
        resp = conn.getresponse()
        text = resp.read(1 << 16).decode(errors="replace")
    finally:
        conn.close()

    def field(tag):
        m = re.search(rf"<{tag}>([^<]+)</{tag}>", text)
        return m.group(1).strip() if m else ""
    if resp.status != 200:
        raise Refused(re.sub(r"[^A-Za-z0-9.]", "", field("Code"))[:60])
    got = (field("AccessKeyId"), field("SecretAccessKey"), field("SessionToken"))
    try:
        ends = datetime.datetime.fromisoformat(field("Expiration").replace("Z", "+00:00")).timestamp()
    except ValueError:
        ends = 0
    if not all(got) or not ends:
        raise Refused("")
    return (*got, ends)


class Roles:
    """Each route's role credentials, asked for again five minutes before they end, or at once
    when the route or its stored key changes."""
    def __init__(self, connect, now=time.time):
        self.connect, self.now, self.known, self.lock = connect, now, {}, threading.Lock()

    def creds(self, name, auth, value):
        if not role(auth):  # no role to ask for: the stored key signs, with no session token and no end
            key = split_key(value, own=True)
            if not key:
                raise ValueError("not a signing key")
            return (*key, "", float("inf"))
        with self.lock:  # one request asks; the others wait and find the answer
            key, got = self.known.get(name, (None, None))
            if key != (auth, value) or got[3] - self.now() < 300:
                got = assume_role(auth, value, self.connect, name, self.now())
                self.known[name] = ((auth, value), got)
            return got


def split_key(value, own=False):
    """(access key ID, secret access key) from a stored item, or None if it is not that.
    `own` is for a service outside AWS, whose keys follow no one form."""
    m = (OWN_KEY_RE if own else KEY_RE).fullmatch(value.strip()) if isinstance(value, str) else None
    return m.groups() if m else None


def _enc(raw):
    return urllib.parse.quote(urllib.parse.unquote_to_bytes(raw), safe="-_.~")


def sign(method, host, path, query, headers, body, key_id, secret, region, service, now=None, token=None):
    """(target, headers): the path and query to send, and the headers with the signature added.
    `token` is the session token of a role's temporary credentials.

    What is signed is what is sent: the path and query are rewritten in AWS's canonical form
    (escapes normalised, query sorted), so no proxy or parser can read them differently.
    Signed headers: host, x-amz-date, content-type and every other x-amz-* header.
    """
    stamp = datetime.datetime.fromtimestamp(time.time() if now is None else now, datetime.timezone.utc)
    amz_date, day = stamp.strftime("%Y%m%dT%H%M%SZ"), stamp.strftime("%Y%m%d")
    payload = hashlib.sha256(body or b"").hexdigest()
    out = {k: v for k, v in headers.items() if k.lower() not in OWN | {"host"}}
    out["Host"], out["X-Amz-Date"] = host, amz_date
    if token:
        out["X-Amz-Security-Token"] = token
    if service == "s3":  # S3 wants the body's hash as a header too; other services read it from the signature
        out["X-Amz-Content-Sha256"] = payload

    wire_path = "/".join(_enc(seg) for seg in path.split("/")) or "/"
    # Every service but S3 signs the path with its escapes escaped once more.
    signed_path = wire_path if service == "s3" else urllib.parse.quote(wire_path, safe="/-_.~")
    pairs = sorted((_enc(k), _enc(v)) for k, _, v in (p.partition("=") for p in query.split("&") if p))
    wire_query = "&".join(f"{k}={v}" for k, v in pairs)

    canon = sorted((k.lower(), " ".join(str(v).split())) for k, v in out.items()
                   if k.lower() in ("host", "content-type") or k.lower().startswith("x-amz-"))
    names = ";".join(k for k, _ in canon)
    request = "\n".join([method, signed_path, wire_query, *(f"{k}:{v}" for k, v in canon), "", names, payload])
    cred = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, cred, hashlib.sha256(request.encode()).hexdigest()])
    key = ("AWS4" + secret).encode()
    for part in (day, region, service, "aws4_request"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.digest(key, to_sign.encode(), "sha256").hex()
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={key_id}/{cred}, SignedHeaders={names}, Signature={signature}"
    return wire_path + ("?" + wire_query if wire_query else ""), out
