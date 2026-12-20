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
# A code the owner got wrong: the approval page shows it under its button, in these words, and
# keeps the form. Any other refusal is a page of its own.
WRONG_CODE = "wrong code; enter the code the authenticator shows now"
USED_CODE = "code already used; wait for the authenticator's next code"
TOO_MANY = "too many attempts; try again after five minutes"
WRONG_PASSWORD = "Incorrect password. Try again."
CHALLENGE_EXPIRED = "Verification expired. Enter your password again."
CODE_ERRORS = {
    WRONG_PASSWORD: WRONG_PASSWORD,
    CHALLENGE_EXPIRED: CHALLENGE_EXPIRED,
    WRONG_CODE: "That code is not right. Enter the code your authenticator shows now.",
    USED_CODE: "That code was already used. Wait for your authenticator to show a new code, then enter it.",
    TOO_MANY: "Too many attempts. Try again in five minutes.",
}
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
    return path in ("/settings", "/home", "/workloads", "/v1/workload-check", "/jobs", "/v1/jobs", "/login", "/logout", "/sessions", "/v1/native-session", "/connections", "/v1/route-requests", "/v1/bellhop-grants", "/v1/updates") or path.startswith(("/pair/", "/approve/"))


def proof(key, method, path, peer):
    return hmac.digest(key, "\0".join((method, path, peer)).encode(), "sha256").hex()


def request(message, timeout=450):
    # The signed-in inbox merges bounded job, profile and history lists. Requests stay at LIMIT.
    limit = 4 * LIMIT if message.get("op") == "owner-jobs" else LIMIT
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(SOCKET)
        sock.sendall(json.dumps(message).encode() + b"\n")
        with sock.makefile("rb") as stream:
            line = stream.readline(limit + 1)
        if len(line) > limit or not line.endswith(b"\n"):
            raise OSError("invalid approval response")
        return json.loads(line)
