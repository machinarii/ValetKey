"""access_check against a synthetic MCP server on loopback (plain HTTP stands in for HTTPS)."""
import http.client
import http.server
import json
import threading
import unittest
from unittest import mock

from broker.brokerlib import access_check
from broker.tests import fake_sts
from broker.brokerlib.routes import ApiRoute, Routes

KEY = "synthetic-key-123456"
TOOLS = [
    {"name": "list_domains", "description": "Lists domains", "annotations": {"readOnlyHint": True}},
    {"name": "create_record", "description": "Adds a DNS record",
     "annotations": {"readOnlyHint": False, "destructiveHint": False}},
    {"name": "delete_record", "description": "Removes a record"},  # unlabelled: may change or delete
    {"name": "whoami", "description": f"Your key is {KEY}", "annotations": {"readOnlyHint": True}},
]


class FakeMcp(http.server.BaseHTTPRequestHandler):
    sse = False
    calls = []
    role_key = fake_sts.TEMP[0]  # the only AWS identity this server lets in

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        if raw.startswith(b"Action="):  # this server is AWS's token service too
            return self.reply(*fake_sts.answer(self.headers.get("Authorization"), raw, "2999-01-01T00:00:00Z"), "text/xml")
        body = json.loads(raw)
        FakeMcp.calls.append((body["method"], self.headers.get("Mcp-Session-Id")))
        FakeMcp.auth = self.headers.get("Authorization")
        FakeMcp.token = self.headers.get("X-Amz-Security-Token")
        if (not FakeMcp.auth.startswith(("AWS4-HMAC-SHA256 Credential=" + FakeMcp.role_key, f"Bearer {KEY}"))
                or FakeMcp.auth.endswith("0" * 8)):
            return self.reply(403 if FakeMcp.token else 401, b"")
        if "id" not in body:
            return self.reply(202, b"")
        if body["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fake"}, "capabilities": {}}
        elif body["method"] == "tools/list":  # two pages
            cursor = body.get("params", {}).get("cursor")
            result = {"tools": TOOLS[2:]} if cursor else {"tools": TOOLS[:2], "nextCursor": "p2"}
        else:
            return self.reply(200, json.dumps({"jsonrpc": "2.0", "id": body["id"],
                                               "error": {"code": -32601}}).encode())
        msg = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode()
        if FakeMcp.sse:
            self.reply(200, b"event: message\ndata: " + msg + b"\n\n", "text/event-stream")
        else:
            self.reply(200, msg)

    def reply(self, status, data, kind="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Mcp-Session-Id", "s-1")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def route(name="dns", upstream="https://mcp.example.com", paths=("/mcp",), methods=("POST",), item="dns-api-key"):
    return ApiRoute(name, "local", item, upstream, "Bearer {}", list(methods), list(paths), ["devbox"])


class AccessCheckTests(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeMcp)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.connect = lambda host: http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        FakeMcp.calls, FakeMcp.sse = [], False

    def run_check(self, *routes, value=KEY):
        rs = Routes()
        for r in routes:
            rs.api[r.name] = r
        return access_check.check(rs, "local", "dns-api-key", value, connect=self.connect)

    def test_lists_tools_by_group_and_hides_the_key(self):
        for sse in (False, True):
            with self.subTest(sse=sse):
                FakeMcp.sse, FakeMcp.calls = sse, []
                [r] = self.run_check(route())["routes"]
                self.assertEqual((r["check"], r["server"], r["nodes"]), ("ok", "fake", ["devbox"]))
                self.assertEqual([(t["name"], t["group"]) for t in r["tools"]],
                                 [("list_domains", "read"), ("create_record", "change"),
                                  ("delete_record", "delete"), ("whoami", "read")])
                self.assertNotIn(KEY, json.dumps(r))
                # The session the server gave is used after initialize; no tool is ever called.
                self.assertEqual([m for m, _ in FakeMcp.calls],
                                 ["initialize", "notifications/initialized", "tools/list", "tools/list"])
                self.assertEqual({s for m, s in FakeMcp.calls[1:]}, {"s-1"})

    def test_a_key_in_the_address_or_a_header_of_its_own_is_sent_where_the_route_says(self):
        seen = []
        original = FakeMcp.do_POST

        def spy(handler):
            seen.append((handler.path, handler.headers.get("X-Key"), handler.headers.get("Authorization")))
            handler.headers["Authorization"] = "Bearer " + KEY  # the fake only knows a Bearer key
            original(handler)
        with mock.patch.object(FakeMcp, "do_POST", spy):
            asked = route()
            asked.query, asked.auth = "apiKey", "{}"
            self.assertEqual(self.run_check(asked)["routes"][0]["check"], "ok")
            self.assertEqual(seen[0], ("/mcp?apiKey=" + KEY, None, None))
            del seen[:]
            own = route()
            own.auth_header, own.auth = "X-Key", "{}"
            self.assertEqual(self.run_check(own)["routes"][0]["check"], "ok")
            self.assertEqual(seen[0], ("/mcp", KEY, None))
            two = route()
            two.also = {"X-Two": "dns-api-key"}  # found by either of its items, and not tested with one value
            self.assertEqual(self.run_check(two)["routes"][0]["check"], "not-tested")
            lab = route()
            lab.own_port = True
            self.assertEqual(self.run_check(lab)["routes"][0]["check"], "not-tested")

    def test_a_token_the_broker_fetches_is_asked_for_and_used_for_the_tools(self):
        from broker.tests.test_minted import TokenService
        fetched = route()
        fetched.auth = "client-credentials:https://login.example.com/token"
        service = TokenService(doc={"access_token": KEY, "expires_in": 600})  # the fake server knows this one token
        connect = lambda host: service(host) if host == "login.example.com" else self.connect(host)  # noqa: E731
        rs = Routes()
        rs.api[fetched.name] = fetched
        [r] = access_check.check(rs, "local", "dns-api-key", "app-id:app-secret", connect=connect)["routes"]
        self.assertEqual((r["check"], len(r["tools"]), len(service.asked)), ("ok", 4, 1))
        self.assertNotIn("app-secret", json.dumps(r))
        [r] = access_check.check(rs, "local", "dns-api-key", "no colon", connect=connect)["routes"]
        self.assertEqual((r["check"], r["detail"]), ("refused", "The stored value is not <client ID>:<client secret>."))
        service.status = 401
        [r] = access_check.check(rs, "local", "dns-api-key", "app-id:app-secret", connect=connect)["routes"]
        self.assertEqual(r["check"], "refused")
        fetched.auth, fetched.item, fetched.methods = "github-app:12345/678", "dns-api-key/notes", ["GET"]
        [r] = access_check.check(rs, "local", "dns-api-key", "not a key", connect=connect)["routes"]  # found by its item's name
        self.assertEqual((r["check"], r["detail"]), ("refused", "The stored value is not a PEM private key."))

    def test_refused_key(self):
        [r] = self.run_check(route(), value="wrong-key-000000")["routes"]
        self.assertEqual(r["check"], "refused")
        self.assertIn("401", r["detail"])

    def test_a_key_that_signs_requests_itself_is_checked_by_its_form_only(self):
        files = route()
        files.auth = "sigv4-key:auto/s3"
        [r] = self.run_check(files, value="0a1b2c3d4e5f:lower/Case+secret=")["routes"]
        self.assertEqual((r["check"], "right form" in r["detail"]), ("not-tested", True))
        [r] = self.run_check(files, value="one-fixed-token")["routes"]
        self.assertEqual(r["check"], "refused")
        self.assertEqual(FakeMcp.calls, [])  # nothing was sent to the service

    def test_an_aws_route_is_asked_with_signed_requests(self):
        aws = route()
        aws.auth = fake_sts.AUTH
        [r] = self.run_check(aws, value=fake_sts.STORED)["routes"]
        self.assertEqual((r["check"], len(r["tools"])), ("ok", 4))
        # Asked as the route's role, never with the stored user key.
        self.assertRegex(FakeMcp.auth, r"^AWS4-HMAC-SHA256 Credential=ASIAIOSFODNN7EXAMPLE/\d{8}/us-east-1/aws-mcp/"
                         r"aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, "
                         r"Signature=[0-9a-f]{64}$")
        self.assertEqual(FakeMcp.token, fake_sts.TEMP[2])
        for secret in (*fake_sts.TEMP[1:], fake_sts.USER[1]):
            self.assertNotIn(secret, json.dumps(r))

        self.addCleanup(setattr, FakeMcp, "role_key", FakeMcp.role_key)
        FakeMcp.role_key = "ASIAOTHER"  # AWS gives the role, the service does not let it in
        [r] = self.run_check(aws, value=fake_sts.STORED)["routes"]
        self.assertEqual(r["check"], "refused")
        self.assertIn("the role's policy must allow this", r["detail"])

        FakeMcp.calls = []
        aws.auth += "-other"  # a role this key's user may not assume
        [r] = self.run_check(aws, value=fake_sts.STORED)["routes"]
        self.assertEqual((r["check"], FakeMcp.calls), ("refused", []))
        self.assertIn("(AccessDenied). The key's user must be allowed to assume that role.", r["detail"])
        [r] = self.run_check(aws, value="AKIAIOSFODNN7REPLACED:" + fake_sts.USER[1])["routes"]
        self.assertIn("(InvalidClientTokenId). It refused the key.", r["detail"])
        [r] = self.run_check(aws)["routes"]  # one fixed key: nothing to sign with, so nothing is sent
        self.assertEqual((r["check"], FakeMcp.calls), ("refused", []))
        self.assertIn("<access key ID>:<secret access key>", r["detail"])

        rest = route("rest", upstream="https://api.example.com", paths=("/v1/reports",))
        rest.auth = fake_sts.AUTH  # not an MCP server: the key is still checked, by asking for the role
        [r] = self.run_check(rest, value=fake_sts.STORED)["routes"]
        self.assertEqual((r["check"], FakeMcp.calls), ("not-tested", []))
        self.assertIn("AWS accepted the key and gave the route's role.", r["detail"])

    def test_only_mcp_looking_post_routes_get_a_handshake(self):
        rs = self.run_check(route("rest", upstream="https://api.example.com", paths=("/v1/reports",)),
                            route("getonly", methods=("GET",)),
                            route("other", item="another-key"))["routes"]
        self.assertEqual([(r["name"], r["check"]) for r in rs], [("getonly", "not-tested"), ("rest", "not-tested")])
        self.assertEqual(FakeMcp.calls, [])

    def test_unreachable_service(self):
        self.connect = lambda host: http.client.HTTPConnection("127.0.0.1", 1, timeout=2)
        [r] = self.run_check(route())["routes"]
        self.assertEqual(r["check"], "error")


if __name__ == "__main__":
    unittest.main()
