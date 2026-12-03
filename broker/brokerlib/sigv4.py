"""AWS Signature Version 4, for routes whose auth is "sigv4:<region>/<service>".

AWS takes no fixed key in a header: every request carries a signature made with the secret
access key. So the broker signs the request itself and sends it straight to AWS; fnox's
placeholder swap cannot do that. The caller never holds any part of the key.

The stored item is "<access key ID>:<secret access key>", one value so both parts rotate together.
shortcut: long-lived IAM user keys only, no session token; upgrade if a route needs a role.
"""
import datetime
import hashlib
import hmac
import re
import time
import urllib.parse

AUTH_RE = re.compile(r"sigv4:([a-z0-9-]{1,32})/([a-z0-9-]{1,64})")
KEY_RE = re.compile(r"([A-Z0-9]{16,128}):([A-Za-z0-9/+=]{16,256})")
# Services that hand out credentials or stored secrets in their replies. An agent cannot propose
# a route to one; the owner can still write it in routes.toml.
NOT_PROPOSED = {"sts", "iam", "secretsmanager"}
# Set here, never taken from the caller.
OWN = {"authorization", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256"}


def scope(auth):
    """(region, service) for a SigV4 route's auth, else None."""
    m = AUTH_RE.fullmatch(auth) if isinstance(auth, str) else None
    return m.groups() if m else None


def split_key(value):
    """(access key ID, secret access key) from a stored item, or None if it is not that."""
    m = KEY_RE.fullmatch(value.strip()) if isinstance(value, str) else None
    return m.groups() if m else None


def _enc(raw):
    return urllib.parse.quote(urllib.parse.unquote_to_bytes(raw), safe="-_.~")


def sign(method, host, path, query, headers, body, key_id, secret, region, service, now=None):
    """(target, headers): the path and query to send, and the headers with the signature added.

    What is signed is what is sent: the path and query are rewritten in AWS's canonical form
    (escapes normalised, query sorted), so no proxy or parser can read them differently.
    Signed headers: host, x-amz-date, content-type and every other x-amz-* header.
    """
    stamp = datetime.datetime.fromtimestamp(time.time() if now is None else now, datetime.timezone.utc)
    amz_date, day = stamp.strftime("%Y%m%dT%H%M%SZ"), stamp.strftime("%Y%m%d")
    payload = hashlib.sha256(body or b"").hexdigest()
    out = {k: v for k, v in headers.items() if k.lower() not in OWN | {"host"}}
    out["Host"], out["X-Amz-Date"] = host, amz_date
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
