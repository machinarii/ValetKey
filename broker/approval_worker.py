#!/usr/bin/python3 -I
"""Private broker service. Console-only enrollment; entry can forward bounded operations."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import socketserver
import struct
import subprocess
import sys

if __package__:
    from .brokerlib.approval_rpc import SOCKET, LIMIT
    from .brokerlib.approvals import Approvals, BROKER, Refused
    from .brokerlib.identity import Whois
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from brokerlib.approval_rpc import SOCKET, LIMIT
    from brokerlib.approvals import Approvals, BROKER, Refused
    from brokerlib.identity import Whois


def install(org, route):
    if org not in ("local", "infra"):
        return False
    action = "restore" if route is None else "activate"
    unit = f"valetkey-broker-{action}@{org}.service"
    return subprocess.run(["/usr/bin/systemctl", "start", unit], capture_output=True).returncode == 0


def dispatch(store, identity, msg, admin):
    op = msg["op"]
    if op == "set-console-password":
        if not admin:
            raise Refused(403, "broker console required")
        if "owner" in msg:
            raise Refused(400, "The owner password applies to all devices. Update the broker CLI first.")
        if __package__:
            from .brokerlib.console import set_password
        else:
            from brokerlib.console import set_password
        return set_password(store, msg["password"])
    if op in ("open-pair", "bellhop-list", "bellhop-remove", "code-propose", "code-approved"):
        if not admin:
            raise Refused(403, "broker console required")
        if op == "code-propose":  # the broker's own updater, as root: a newer commit of the broker's code
            return store.propose(BROKER, msg["spec"])
        if op == "code-approved":
            return store.bellhop_updates(BROKER)
        if op == "bellhop-list":
            return store.bellhop_grants()
        return store.remove_bellhop_grant(msg["id"]) if op == "bellhop-remove" else store.open_pairing(msg["owner"])
    if op == "tools-seen":  # from the entry service, which checked that the read service sent it
        return store.tools_seen(msg["org"], msg["route"], msg["tools"])
    peer = str(ipaddress.ip_address(msg["peer"]))
    session_verified = False
    if op in ("approve", "reject", "review", "pending", "console-password", "console-login", "console-logout",
              "console-check", "console-settings", "workload-admin", "owner-jobs", "native-sessions"):
        if __package__:
            from .brokerlib.console import session
        else:
            from brokerlib.console import session
        who, tagged, stable = identity.device(peer)
        if not who or tagged:
            raise Refused(403,"Untagged approver device required")
        result = session(store,who,stable,msg)
        if op.startswith("console-"):
            return result
        if not result["signed_in"]:
            raise Refused(403,"Sign in again")
        session_verified = True
    if op in ("workload-check", "workload-admin"):
        if __package__:
            from .brokerlib.workloads import handle
        else:
            from brokerlib.workloads import handle
        if not session_verified:
            who, tagged, stable = identity.device(peer)
        return handle(store, who, stable, msg["body"], owner=session_verified)
    if op in ("agent-jobs", "owner-jobs", "github-authorize", "ssh-prepare", "ssh-generator"):
        if __package__:
            from .brokerlib.jobs import handle
        else:
            from brokerlib.jobs import handle
        if op != "owner-jobs":
            who, tagged, stable = identity.device(peer)
        return handle(store, who, stable, msg["body"], owner=session_verified, github=op=="github-authorize",
                      prepare_ssh=op=="ssh-prepare", ssh_binding=msg.get("ssh_binding"),
                      generator=op=="ssh-generator")
    if op in ("native-report", "native-sessions"):
        if __package__:
            from .brokerlib.native_sessions import handle
        else:
            from brokerlib.native_sessions import handle
        if op == "native-report":
            who, tagged, stable = identity.device(peer)
        if not who:
            raise Refused(403, "Unknown device or tagged approver")
        return handle(store, who, msg, stable, session_verified=session_verified)
    if not session_verified:
        who, tagged = identity.identity(peer)
    if not who:
        raise Refused(403, "unknown device")
    if op == "propose":
        return store.propose(who, msg["spec"])
    if op == "updates":
        return store.updates_waiting(who)
    if op == "bellhop-grants":
        return {"grants": store.bellhop_grants(who), "updates": store.bellhop_updates(who),
                "installs": store.bellhop_installs(who)}
    if tagged or who not in store.policy()[1].owner_nodes:
        raise Refused(403, "untagged approver device required")
    if op == "pending":
        return store.pending(who, overview=msg.get("overview") is True)
    rid = msg["id"]
    if not isinstance(rid, str) or not re.fullmatch("[0-9a-f]{40}", rid):
        raise Refused(404, "unknown link")
    if op == "pair-view":
        return {"uri": store.pair(who, rid), "expires": store.pairing_expires(who, rid)}
    if op == "review":
        return store.review(who, rid)
    if op == "reject":
        return store.reject(who, rid)
    if op == "approve" and session_verified:
        return store.approve(who, rid, "", msg.get("lasts", 0), session_verified=True)
    if not isinstance(msg.get("code"), str):
        raise Refused(400, "code required")
    if op == "pair-confirm":
        return store.pair(who, rid, msg["code"])
    raise Refused(400, "unknown operation")


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if uid not in (0, self.server.entry_uid):
            return
        try:
            line = self.rfile.readline(LIMIT + 1)
            if len(line) > LIMIT or not line.endswith(b"\n"):
                raise ValueError
            msg = json.loads(line)
            data = dispatch(self.server.store, self.server.identity, msg, uid == 0)
            result = [200, data]
        except Refused as exc:
            result = [exc.status, str(exc)]
        except (KeyError, ValueError, TypeError, RecursionError):
            result = [400, "invalid request"]
        except Exception:
            result = [503, "approval operation unavailable; check broker services"]
        self.wfile.write(json.dumps(result).encode() + b"\n")


def main():
    key = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "valetkey-broker-approval-key").read_bytes()
    store = Approvals("/var/lib/valetkey-broker-approval/state.sqlite", key, "/etc/valetkey-broker/routes.toml",
                      "/etc/valetkey-broker/entry.toml", install)
    try:
        store.recover()
    except Exception:  # left in 'recovery': route approvals retry it; pairing, updates and the rest keep working
        pass
    Path(SOCKET).unlink(missing_ok=True)
    with socketserver.UnixStreamServer(SOCKET, Handler) as server:
        server.store = store
        server.entry_uid = pwd.getpwnam("valetkey-broker-entry").pw_uid
        server.identity = Whois(ttl=0)
        os.chmod(SOCKET, 0o660)
        server.serve_forever()


if __name__ == "__main__":
    main()
