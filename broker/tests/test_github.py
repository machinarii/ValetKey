"""Synthetic GitHub App, agent CLI and owner inbox. No external service."""
import contextlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from broker import broker_read, broker_front
from broker.brokerlib import github, minted, routes
from broker.brokerlib.approvals import Refused
from broker.tests import test_machine_jobs, test_minted

CONFIG = """
[api.octo]
org = "local"
item = "octo-app"
nodes = ["builder","worker"]
auth = "github-app:123/456"
upstream = "https://api.github.com"
methods = ["POST"]
paths = ["/github"]
github_repo = "demo/widget"
github_bundles = ["github-read","github-ci","github-contribute","github-merge","github-release"]
"""


class GithubFixture(unittest.TestCase):
    fixture = test_machine_jobs.MachineJobs
    setUpStore, open_store, enroll = fixture.setUpStore, fixture.open_store, fixture.enroll
    rpc, agent, owner = fixture.rpc, fixture.agent, fixture.owner

    def setUp(self):
        self.fixture.setUp(self)
        self.original = self.routes.read_text()
        self.routes.write_text(self.original + CONFIG)
        self.route = self.store.policy()[0].api["octo"]

    def authorize(self, bundle, who="builder", **kw):
        body = dict(bundle=bundle, route="octo", binding=self.route.workload_binding(who), **kw)
        return self.rpc(who, "github-authorize", body=body)


class Github(GithubFixture):
    def test_config(self):
        self.assertEqual(self.route.item, "octo-app/notes")
        for src, dst in (("demo/widget", "demo/.."), ("github-ci", "github-admin"),
                         ("github-ci", "github-rerun"),
                         ("github-app:123/456", "Bearer {}"), ("api.github.com", "example.org"),
                         ("/github", "/"), ("POST", "GET"), ("worker", "laptop")):
            self.routes.write_text(self.original + CONFIG.replace(src, dst))
            with self.assertRaises(routes.RoutesError):
                self.store.policy()
        self.assertTrue(broker_front.loopback_only("entry", "/v1/github-authorize"))

    def test_single_use(self):
        for bundle, args in (("merge", dict(number=2)), ("release", dict(tag="v1.2.3"))):
            def request(sha="a"*40, who="builder"):
                return self.authorize(bundle, who, sha=sha, **args)
            pending = request()
            self.assertEqual(pending, request())
            self.owner("approve", id=pending["id"])
            self.assertEqual(request("b"*40)["state"], "pending")
            self.assertEqual(request(who="worker")["state"], "pending")
            self.assertEqual(request()["state"], "authorized")
            self.assertEqual(request()["state"], "pending")
            self.assertEqual(self.agent("status", id=pending["id"])["state"], "completed")

    def test_contribution(self):
        with self.assertRaises(Refused):
            self.agent("request", kind="github", target="worker", scope="github-contribute")
        with self.assertRaises(Refused):
            self.agent("github", bundle="contribute")
        pending = self.authorize("contribute")
        from broker.brokerlib import inbox
        page = inbox.render(dict(prefix="/entry", page_token="synthetic"), self.token, self.owner("inbox"))
        self.assertIn("github-contribute", page)
        self.assertIn("Approve for 1 hour", page)
        self.assertIn("Any process on this machine", page)
        self.assertIn("BUILDER → GitHub", page)
        self.owner("approve", id=pending["id"])
        for _ in range(2):
            self.assertEqual(self.authorize("contribute")["state"], "authorized")
        self.routes.write_text(self.original + CONFIG.replace("123/456", "123/999"))
        with self.assertRaises(Refused):
            self.authorize("contribute")
        self.routes.write_text(self.original + CONFIG)
        self.owner("revoke", id=pending["id"])
        pending = self.authorize("contribute")
        self.owner("approve", id=pending["id"])
        self.now += 3601
        self.assertEqual(self.authorize("contribute")["state"], "pending")

    def test_closed_api(self):
        h = Mock(command="POST")
        h.server.ctx = {"now": lambda: self.now, "cache": Mock(), "minted": Mock()}
        h.server.ctx["cache"].peek.return_value = "synthetic-private"
        tokens = h.server.ctx["minted"]
        tokens.token.return_value = "synthetic-token"
        request = dict(op="pr view", repo="demo/widget", number=42)
        def call(rest="/github", query="", who="builder", **changes):
            h.read_body.return_value = json.dumps({**request, **changes}).encode()
            return broker_read.Handler.api(h, who, self.route, rest, query)
        for changes in (dict(repo="other/widget"), dict(number=True), dict(op="api"),
                        dict(headers={}), dict(query="x"), dict(rest="/github/api"), dict(who="other")):
            call(**changes)
        tokens.token.assert_not_called()
        with patch.object(broker_read, "direct_conn") as conn:
            upstream = conn.return_value
            reply = upstream.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"number":42,"body":"omitted","head":{"sha":"abc"}}'
            call()
            self.assertEqual(upstream.request.call_args.args[:3], ("GET", "/repos/demo/widget/pulls/42", None))
            self.assertEqual(tokens.token.call_args.kwargs["github"],
                             dict(repositories=["widget"], permissions={"pull_requests":"read"}))
            h.send_json.assert_called_once_with(200, {"number":42,"head_sha":"abc"})
            reply.read.return_value = b'{"title":"synthetic-token"}'
            call()
            reply.status = 302
            call()
            self.assertEqual(h.send_json.call_count, 1)

    def test_cli(self):
        fn = self.client["github_command"]
        call = Mock(return_value=(200, "[]"))
        with patch.dict(fn.__globals__, call=call, _broker_url=lambda: "https://broker.invalid"), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            flags = ["-R","demo/widget","--route","octo"]
            fn(["run","view","3","--log-failed",*flags])
            call.assert_called_once_with("POST", "/local/octo/github",
                                         dict(op="run failed", repo="demo/widget", number=3), timeout=60)
            for args in (["auth","token"], ["api","repos"], ["pr","merge","3"], ["pr","view","3","--web"]):
                with self.assertRaises(SystemExit):
                    fn(flags + args)
            self.assertEqual(call.call_count, 1)
            call.return_value = (202, '{"id":"pending-id"}')
            with self.assertRaisesRegex(SystemExit, "pending-id.*entry/login"):
                fn(flags + ["pr", "merge", "3", "--match-head-commit", "c"*40])

    def test_write_dispatch(self):
        h, auth, connect = Mock(), Mock(), Mock()
        h.server.ctx = {"cache":Mock(), "minted":Mock()}
        h.server.ctx["cache"].peek.return_value = "synthetic-key"
        h.server.ctx["minted"].token.return_value = "synthetic-token"
        conn = connect.return_value
        def call(op, **fields):
            body = json.dumps(dict(repo="demo/widget", op=op, **fields)).encode()
            github.serve(h, "builder", self.route, "/github", "", body, connect, auth)
        auth.return_value = {"state":"pending", "id":"opaque"}
        call("pr merge", number=12, sha="a"*40)
        connect.assert_not_called()
        auth.return_value = {"state":"authorized"}
        reply = conn.getresponse.return_value
        reply.status = 200
        reply.read.return_value = b'{"merged":true}'
        call("pr merge", number=12, sha="a"*40)
        method, path, payload, _ = conn.request.call_args.args
        self.assertEqual((method,path,json.loads(payload)), ("PUT","/repos/demo/widget/pulls/12/merge",{"sha":"a"*40}))
        reply.read.return_value = b'{"object":{"type":"commit","sha":"changed"}}'
        call("release create", tag="v1.0.0", sha="a"*40)
        self.assertEqual(conn.request.call_count, 2)
        self.assertEqual(conn.request.call_args.args[0], "GET")
        reply.read.side_effect = [json.dumps({"object":{"type":"commit","sha":"a"*40}}).encode(),
                                  b'{"tag_name":"v1.0.0"}']
        call("release create", tag="v1.0.0", sha="a"*40)
        self.assertEqual(conn.request.call_args.args[:2], ("POST", "/repos/demo/widget/releases"))
        self.route.github_bundles = ["github-read"]
        call("issue comment", number=1, body="test")
        self.assertEqual(conn.request.call_count, 4)

    def test_ci(self):
        result = github.project("run failed", {"jobs":[dict(id=1, conclusion="failure", logs="omit",
            steps=[dict(number=2, conclusion="failure", name="omit")])]})
        self.assertEqual(result, [dict(id=1, conclusion="failure", steps=[2])])

    def test_scoped_token_cache(self):
        service = test_minted.TokenService(201, {"token":"synthetic-test"})
        cache = minted.Tokens(service)
        with patch.object(minted, "rsa_key"), patch.object(minted, "jwt", return_value="synthetic"):
            for repo in ("one", "one", "two"):
                cache.token("octo", self.route.auth, "synthetic", github=dict(repositories=[repo]))
        self.assertEqual([json.loads(req[3])["repositories"] for req in service.asked], [["one"], ["two"]])
