#!/usr/bin/python3 -I
"""TLS front door of the credential broker (design §4).

The only listener on the broker VM's Tailscale address. Dispatches /local/..., /infra/... and
/entry/... to the loopback services, stripping the prefix and replacing X-Broker-Peer with the
TCP peer address of the TLS connection. Backends trust that header only from 127.0.0.1, so no
incoming X-Broker-Peer or X-Broker-Loopback ever passes through. Backend paths meant for loopback
callers only (refresh, names, the entry suspect marks) are answered 404 here without forwarding.
"""
import argparse
from contextlib import closing
import http.client
import json
import re
import os
import socket
import ssl
import subprocess
import sys
import urllib.parse

if __package__:
    from .brokerlib import approval_rpc
    from .brokerlib.httpbase import BrokerHandler, BrokerServer
else:  # installed as a script next to brokerlib/
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from brokerlib import approval_rpc
    from brokerlib.httpbase import BrokerHandler, BrokerServer

MAX_BODY = 50 * 1024 * 1024
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}
DROP_IN = HOP | {"x-broker-workloads", "x-broker-peer", "x-broker-loopback", approval_rpc.HEADER.lower()}
# Added by this server (or by send_response) on every reply, so the backend's copy is dropped.
DROP_OUT = HOP | {"server", "date", "strict-transport-security", "x-frame-options",
                  "x-content-type-options"}
LOOPBACK_SEGMENTS = {"refresh", "names"}
LOOPBACK_PATHS = {"/v1/github-authorize", "/v1/workload-check", "/v1/suspect", "/v1/unsuspect", "/v1/oauth-refresh"}


def loopback_only(prefix, rest):
    """True for backend paths that only loopback callers may use."""
    for path in (rest, urllib.parse.unquote(rest)):
        path = "/" + path.strip("/")
        if path.split("/")[1] in LOOPBACK_SEGMENTS:
            return True
        if prefix == "entry" and path in LOOPBACK_PATHS:
            return True
    return False


class AdapterConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


class Handler(BrokerHandler):
    def send_message(self, who, rest, body):
        # The adapter authenticates this front process, resolves the peer and enforces grants.
        with closing(AdapterConnection(self.server.ctx["adapter"], timeout=20)) as conn:
            conn.request("POST", rest, body, {"X-Broker-Peer":who, "Content-Type":"application/json"})
            resp = conn.getresponse()
            data = resp.read(65537)
            if resp.status != 200 or len(data) > 65536:
                return self.deny("mailbox", 403, "delivery refused")
            self.send_json(200, json.loads(data))
            self.audit(who, "mailbox", 200)

    def handle_guarded(self):
        self.guarded(self.handle_any, self.client_address[0], "-")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_guarded

    def deny(self, route, status, msg):
        self.send_text(status, msg)
        self.audit(self.client_address[0], route, status)

    def end_headers(self):
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def admitted(self, who, prefix, rest):
        ctx = self.server.ctx
        key = ctx["approval_front"]
        if not key:
            return False
        path = "/v1/workload-check"
        headers = {"X-Broker-Peer": who, "Content-Type": "application/json",
                   approval_rpc.HEADER: approval_rpc.proof(key, "POST", path, who)}
        conn = http.client.HTTPConnection(*ctx["backends"]["entry"], timeout=15)
        try:
            route = prefix + "/" + rest.split("/", 2)[1]
            conn.request("POST", path, json.dumps(dict(method=self.command, route=route)), headers)
            response = conn.getresponse()
            if response.status != 200:
                return False
            verdict = response.read(66).strip()
            if re.fullmatch(b"pass|[a-f0-9]{64}", verdict):
                return verdict.decode()
            return False
        except (OSError, http.client.HTTPException):
            return False
        finally:
            conn.close()

    def handle_any(self):
        who = self.client_address[0]
        if "#" in self.path:  # no legitimate client sends a fragment
            return self.deny("-", 400, "bad request target")
        # Same parser the backends use, so the two can never disagree on what the path is.
        parts = urllib.parse.urlsplit("/" + self.path.lstrip("/") if self.path.startswith("/") else "/\0")
        seg = parts.path.lstrip("/").split("/", 1)
        prefix = seg[0]
        backends = self.server.ctx["backends"]
        if self.path == "/" and self.command in ("GET", "HEAD") and "entry" in backends:
            # Use the normal entry path so the browser sends its path-scoped session cookie.
            self.send_response(302)
            self.send_header("Location", "/entry/home")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return self.audit(who, "entry", 302)
        adapter = prefix == "mailbox" and self.server.ctx.get("adapter")
        if adapter:
            if self.command != "POST" or not re.fullmatch(r"/mailbox/v1/[a-z][a-z0-9-]{0,31}", self.path):
                self.close_connection = True
                return self.deny(prefix, 404, "not found")
        elif prefix not in backends:
            return self.deny("-", 404, "not found")
        rest = "/" + (seg[1] if len(seg) > 1 else "")
        rest = "/" + rest.lstrip("/")
        if loopback_only(prefix, rest):
            return self.deny(prefix, 404, "not found")
        if len(self.headers.get_all("Content-Length") or []) > 1:
            self.close_connection = True
            return self.deny(prefix, 400, "bad content length")
        body = None
        if self.headers.get("Content-Length", "").strip() not in ("", "0"):
            body = self.read_body(16384 if adapter else MAX_BODY)
            if body is None:
                self.close_connection = True
                return self.deny(prefix, 413, "body too large or invalid")
        verdict = None
        if self.server.ctx.get("workloads"):
            verdict = self.admitted(who, prefix, rest)
            if not verdict:
                return self.deny(prefix, 403, "workload access refused")
        elif prefix == "entry" and rest == "/workloads":
            return self.deny(prefix, 404, "workload enforcement disabled")
        if adapter:
            if not body or verdict not in (None, "pass"):
                return self.deny(prefix, 403, "delivery refused")
            try:
                return self.send_message(who, rest, body)
            except (OSError, ValueError, RecursionError, http.client.HTTPException):
                return self.deny(prefix, 502, "adapter unavailable")
        host, port = backends[prefix]
        headers = {k: v for k, v in self.headers.items() if k.lower() not in DROP_IN}
        if verdict:
            headers["X-Broker-Workloads"] = verdict
        headers["Host"] = f"{host}:{port}"
        headers["X-Broker-Peer"] = who
        if prefix == "entry" and approval_rpc.sensitive(rest):
            key = self.server.ctx["approval_front"]
            if not key:
                return self.deny("approval", 503, "broker approvals unavailable")
            headers[approval_rpc.HEADER] = approval_rpc.proof(key, self.command, rest, who)
        target = rest + ("?" + parts.query if parts.query else "")
        conn = http.client.HTTPConnection(host, port, timeout=600)
        try:
            conn.request(self.command, target, body=body, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException):
            conn.close()
            return self.deny(prefix, 502, "backend unavailable")
        self.broker(resp, conn)
        self.audit(who, prefix, resp.status)

    def broker(self, resp, conn):
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in DROP_OUT:
                self.send_header(k, v)
        length = resp.getheader("Content-Length")
        chunked = length is None and self.command != "HEAD" and resp.status not in (204, 304)
        if length is not None:
            self.send_header("Content-Length", length)
        elif chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            while True:  # stream (server-sent events stay live)
                chunk = resp.read1(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
                self.wfile.flush()
            if chunked:
                self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            self.close_connection = True  # client went away or backend broke mid-body
        finally:
            conn.close()


def parse_backend(text):
    name, sep, addr = text.partition("=")
    host, sep2, port = addr.rpartition(":")
    if not (sep and sep2 and name and host and port.isdigit()):
        raise argparse.ArgumentTypeError(f"backend must be NAME=HOST:PORT, got {text!r}")
    return name, (host, int(port))


def parse_args(argv):
    ap = argparse.ArgumentParser(prog="broker_front.py")

    ap.add_argument("--communication-socket", help="Trusted local adapter socket under /run/")
    ap.add_argument("--backend", action="append", type=parse_backend, required=True,
                    help="NAME=HOST:PORT, repeatable")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tls-dir", help="listen on the Tailscale IPv4, port 443, cert.pem/key.pem here")
    mode.add_argument("--plain", action="store_true", help="no TLS (tests); needs --bind")
    ap.add_argument("--bind", help="HOST:PORT for --plain")
    args = ap.parse_args(argv)
    if args.communication_socket and (not re.fullmatch(r"/run/[a-z0-9_-]+/[a-z0-9_-]+[.]sock", args.communication_socket)
                                      or "mailbox" in dict(args.backend)):
        ap.error("Choose one local communication socket under /run/<service>/")
    if args.plain and not args.bind:
        ap.error("--plain needs --bind HOST:PORT")
    return args


def build_server(args, **overrides):
    """Configured, not yet serving. Overrides (tests): audit_out."""
    if not isinstance(args, argparse.Namespace):
        args = parse_args(args)
    ctx = {"workloads": bool(os.environ.get("VALETKEY_WORKLOADS")), "backends": dict(args.backend), "approval_front": approval_rpc.front_key()}
    ctx["adapter"] = args.communication_socket
    ctx.update(overrides)
    if args.plain:
        host, _, port = args.bind.rpartition(":")
        return BrokerServer((host, int(port)), Handler, ctx)
    ip = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, check=True).stdout.split()[0]
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(os.path.join(args.tls_dir, "cert.pem"), os.path.join(args.tls_dir, "key.pem"))
    srv = BrokerServer((ip, 443), Handler, ctx)
    # Handshake in the handler thread, so a slow or silent peer can't stall accept().
    srv.socket = tls.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    srv = build_server(args)
    host, port = srv.server_address[:2]
    print(f"valetkey-broker-front listening on {host}:{port}: {', '.join(sorted(srv.ctx['backends']))}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
