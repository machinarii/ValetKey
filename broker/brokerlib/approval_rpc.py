"""Bounded local protocol between the entry page and the approval worker."""
import hmac
import json
import os
from pathlib import Path
import socket

SOCKET = "/run/valetkey-broker-approval/worker.sock"
LIMIT = 65536  # one line; an MCP server's tool list, with what changed in it, must fit


HEADER = "X-Broker-Approval-Front"
# How long an approval can last, in seconds; 0 is until the owner removes it.
# The one thing a vault machine may ask to update; the approval page words such a request for the vault.
VAULT_SOURCE = "docker:vaultwarden/server"
LASTS = {0: "until I remove it", 3600: "1 hour", 28800: "8 hours", 86400: "1 day",
         604800: "7 days", 2592000: "30 days"}


def front_key():
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if directory:
        try:
            key = (Path(directory) / "valetkey-broker-approval-front").read_bytes()
        except FileNotFoundError:
            return None
        if len(key) == 64:
            return key
    return None


def sensitive(path):
    return path in ("/v1/route-requests", "/v1/bellhop-grants", "/v1/updates") or path.startswith(("/pair/", "/approve/"))


def proof(key, method, path, peer):
    return hmac.digest(key, "\0".join((method, path, peer)).encode(), "sha256").hex()


def request(message, timeout=450):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(SOCKET)
        sock.sendall(json.dumps(message).encode() + b"\n")
        with sock.makefile("rb") as stream:
            line = stream.readline(LIMIT + 1)
        if len(line) > LIMIT or not line.endswith(b"\n"):
            raise OSError("invalid approval response")
        return json.loads(line)
