"""Typed owner entry. Child processes receive material on pipes or anonymous memory only."""
import datetime
import hmac
import json
import os
import re
import ssl
import subprocess
import time
from contextlib import contextmanager

KINDS = ("ssh-key", "certificate", "certificate-bundle", "json")
CERTS = ("certificate", "certificate-bundle")


class Invalid(Exception):
    """Only fixed, owner-safe errors are suitable for the result page."""


def components(name, kind):
    return {"value": name, "private": name + "-key"} if kind == "certificate-bundle" else {"value": name}


def clean(text, *, optional=False):
    if not isinstance(text, str) or "\0" in text or len(text.encode()) > 32768:
        raise Invalid("Use a text file of 32 KiB or less.")
    text = text.replace("\r\n", "\n").strip()
    if not text and not optional:
        raise Invalid("Complete each required field.")
    return text


@contextmanager
def memory(text):
    with os.fdopen(os.memfd_create("entry"), "w+b") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(text.encode() + b"\n")
        f.seek(0)
        yield f.fileno()


def run(args, text="", fds=()):
    try:
        return subprocess.run(args, input=text.encode(), env={"LC_ALL": "C"}, pass_fds=fds, timeout=5,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise Invalid("Check the file format, validity dates and certificate chain. Use unencrypted keys.") from None


def ssh_public(private, public=""):
    key = clean(private)
    if not re.fullmatch(r"-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+"
                        r"\n-----END OPENSSH PRIVATE KEY-----", key):
        raise Invalid("Use one unencrypted OpenSSH private key including both boundary lines.")
    with memory(key) as fd:
        raw = run(["/usr/bin/ssh-keygen", "-y", "-P", "", "-f", f"/proc/self/fd/{fd}"], fds=(fd,))
    derived = b" ".join(raw.split()[:2])
    if not re.fullmatch(rb"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [a-zA-Z0-9+/=]+", derived):
        raise Invalid("Use a software Ed25519, ECDSA or RSA key.")
    public = clean(public, optional=True)
    if public and ("\n" in public or b" ".join(public.encode().split()[:2]) != derived):
        raise Invalid("The SSH public key does not match the private key.")
    return derived.decode("ascii")


def openssl(*args, text="", fds=()):
    return run(["/usr/bin/openssl", *args], text, fds)


def certificate(leaf, chain, private=None):
    pattern = r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----"
    text = clean(leaf) + "\n" + clean(chain, optional=True)
    blocks = re.findall(pattern, text)
    if not blocks or len(blocks) > 8 or re.sub(pattern, "", text).strip() or len(set(blocks)) != len(blocks):
        raise Invalid("Use one PEM certificate and up to seven intermediates, in issuer order.")
    dates = []
    for i, block in enumerate(blocks):
        # Check the issuer signature of each supplied link. Trust roots are a deployment decision.
        if i:
            with memory(block) as fd:
                openssl("verify", "-partial_chain", "-trusted", f"/proc/self/fd/{fd}",
                        text=blocks[i-1], fds=(fd,))
        for opt in ("-startdate", "-enddate"):
            line = openssl("x509", "-noout", opt, text=block).decode("ascii")
            stamp = ssl.cert_time_to_seconds(line.split("=", 1)[1].strip())
            if opt == "-startdate" and stamp > time.time():
                raise Invalid("A certificate is not valid yet.")
            if opt == "-enddate":
                if stamp <= time.time():
                    raise Invalid("A certificate has expired.")
                dates.append(datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).date().isoformat())
    if private is not None:
        private = clean(private)
        if not re.fullmatch(r"-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\n[A-Za-z0-9+/=\n]+\n-----END \1-----", private):
            raise Invalid("Use one unencrypted PEM private key.")
        key = openssl("pkey", "-passin", "pass:", "-pubout", text=private)
        if key != openssl("x509", "-pubkey", "-noout", text=blocks[0]):
            raise Invalid("The certificate and private key do not match.")
    return clean("\n".join(blocks)), min(dates)


def reject_constant(_):
    raise ValueError


def validate_single(kind, value, fields):
    if kind == "ssh-key":
        return {"public": ssh_public(value, fields.get("public", ""))}
    if kind == "json":
        try:
            if not isinstance(json.loads(clean(value), parse_constant=reject_constant), dict):
                raise ValueError
        except (ValueError, RecursionError):
            raise Invalid("Use a valid JSON object.") from None
    return {}


def store_certificate(bw, req, org, col, items, fields, info):
    """Re-read and validate existing components during the locked write. Never edit them."""
    parts = components(req.name, req.flags["kind"])
    values = {}
    missing = []
    for role, name in parts.items():
        matches = [it for it in items if it["name"] == name]
        if matches:
            if len(matches) != 1 or col not in matches[0]["collectionIds"] or role in req.flags["missing"]:
                raise Invalid("The inventory changed or is ambiguous. Review the existing items.")
            values[role] = clean(matches[0].get("notes"))
        else:
            if role not in req.flags["missing"]:
                raise Invalid("An existing component disappeared. Check the inventory.")
            values[role] = clean(fields.get(role))
            missing.append(role)
    chain = fields.get("chain", "") if "value" in missing else ""
    values["value"], expiry = certificate(values["value"], chain, values.get("private"))
    info["expires"] = expiry
    created = []
    try:
        for role in missing:
            identifier = bw.create_item(parts[role], org, col, values[role], "notes", None,
                                        expiry if role == "value" else None)
            created.append(identifier)
            saved = bw.get_item(identifier).get("notes") or ""
            if not hmac.compare_digest(saved.encode(), values[role].encode()):
                raise Invalid("Vault verification failed. Review the stored components.")
    except Exception:
        for identifier in reversed(created):
            bw.delete_item(identifier)
        raise
    return f"stored {req.name} in {req.org}-org", "stored"
