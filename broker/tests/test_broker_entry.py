import base64
import hashlib
import datetime
import io
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from broker import broker_entry
from broker.brokerlib.identity import Whois
from broker.tests import support

SECRET = "loop-secret-entry"
OWNER_IP, AGENT_IP = "100.64.0.10", "100.64.0.20"
ORG_IDS = {
    "local": {"org_id": "org-local", "collections": {"local-broker-collection": "c-local"}},
    "infra": {"org_id": "org-infra", "collections": {"infra-broker-collection": "c-infra",
                                                     "infra-broker-collection/blog": "c-blog"}},
}
COLLECTIONS = [
    {"id": "c-local", "organizationId": "org-local", "name": "local-broker-collection"},
    {"id": "c-infra", "organizationId": "org-infra", "name": "infra-broker-collection"},
    {"id": "c-blog", "organizationId": "org-infra", "name": "infra-broker-collection/blog"},
]
ENTRY_TOML = 'owner_nodes = ["laptop"]\ntailnet_name = "broker.test.ts.net"\n'


def item(i, name, org, cols, pw=None, notes=None):
    return {"id": i, "name": name, "organizationId": org, "collectionIds": cols,
            "login": {"password": pw}, "notes": notes}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def call(url, method="GET", headers=None, data=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, dict(e.headers), e.read()


class FakeReadBroker(BaseHTTPRequestHandler):
    """Stands in for broker_read's loopback endpoints: GET /names, POST /refresh."""

    def log_message(self, *a):
        pass

    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def ok_secret(self):
        if self.headers.get("X-Broker-Loopback") != SECRET:
            self.server.bad_secret += 1
            self.reply(403, b"not allowed\n")
            return False
        return True

    def do_GET(self):
        if self.path == "/names" and self.ok_secret():
            self.reply(200, json.dumps({"names": sorted(self.server.names),
                                        "expires": getattr(self.server, "expires", {})}).encode())

    def do_POST(self):
        if self.path == "/names" and self.ok_secret():
            return self.reply(200, json.dumps({"names": self.server.names}).encode())
        if self.path == "/refresh" and self.ok_secret():
            self.server.refreshes += 1
            self.reply(204)


def fake_broker(names):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeReadBroker)
    srv.daemon_threads = True
    srv.names, srv.refreshes, srv.bad_secret = list(names), 0, 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TamperBw(broker_entry.Bw):
    """Bw whose read-back returns a different password than was stored. The Task 1 fake bw has
    no 'corrupt_create' switch, so test_verify_mismatch_deletes_new_item swaps this class in."""

    def get_item(self, item_id):
        it = super().get_item(item_id)
        it["login"]["password"] = (it["login"].get("password") or "") + "-tampered"
        return it


class BrokenCreateBw(broker_entry.Bw):
    """Bw whose create_item fails with something other than BwError."""

    def create_item(self, *a, **kw):
        raise KeyError("id")


class BrokerEntryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state_path = self.path("bw-state.json")
        self.now = time.time()
        self.today = time.strftime("%Y%m%d-%H%M%S", time.localtime(self.now))  # a backup's date and time
        self.bw_state([])

        # Existing form tests start with an authenticated owner. Other cookies and
        # the end-to-end login test use the full worker protocol.
        original = broker_entry.Handler.approval_call
        def fixture(handler, who, **msg):
            if msg.get("session") == "fixture-web" and who == "laptop":
                if msg["op"] == "console-check":
                    return {"signed_in": True}
                if msg["op"] == "owner-jobs" and msg["body"] == {"action": "inbox"}:
                    return {"jobs": [], "history": []}
            return original(handler, who, **msg)
        self.enterContext(mock.patch.object(broker_entry.Handler, "approval_call", fixture))

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def write(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)
        return self.path(name)

    def bw_state(self, items):
        support.write_state(self.state_path, {
            "status": "locked", "collections": COLLECTIONS, "items": items,
            "orgs": [{"id": "org-local", "name": "local-org"}, {"id": "org-infra", "name": "infra-org"}]})

    def read_bw(self):
        with open(self.state_path) as f:
            return json.load(f)

    def start(self, local_names=(), infra_names=(), local_url=None, infra_url=None, org_ids=None,
              owner_tags=None):
        self.local = fake_broker(local_names)
        self.infra = fake_broker(infra_names)
        for s in (self.local, self.infra):
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        whois = {"127.0.0.1": "devbox.test.ts.net.", OWNER_IP: "laptop.test.ts.net.",
                 AGENT_IP: "devbox.test.ts.net."}
        env = support.fresh_env(self.state_path, whois)

        def runner(cmd, **kw):
            if owner_tags is not None and cmd[-1] == OWNER_IP:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"Node": {
                    "Name": "laptop.test.ts.net.", "Tags": owner_tags}}).encode())
            return subprocess.run(cmd, env=env, **kw)

        bw_env = self.write("bw.env", "\n".join([
            f"PATH={support.fake_path()}", f"FAKE_BW_STATE={self.state_path}",
            f"BITWARDENCLI_APPDATA_DIR={self.tmp.name}", ""]))
        argv = ["--port", "0",
                "--routes", self.write("routes.toml", ""),
                "--entry-config", self.write("entry.toml", ENTRY_TOML),
                "--state", self.path("requests.json"),
                "--local-url", local_url or f"http://127.0.0.1:{self.local.server_address[1]}",
                "--infra-url", infra_url or f"http://127.0.0.1:{self.infra.server_address[1]}",
                "--loopback-secret-file", self.write("loopback", SECRET + "\n"),
                "--unlock-file", self.write("unlock", "not-a-real-password\n"),
                "--bw-env-file", bw_env,
                "--org-ids", self.write("org-ids.json", json.dumps(org_ids or ORG_IDS))]
        self.audit = io.StringIO()
        srv = broker_entry.build_server(argv, whois=Whois(runner=runner), clock=lambda: self.now,
                                       audit_out=self.audit)
        self.srv = srv
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        def stop():
            srv.shutdown()
            srv.server_close()
            t.join(5)
        self.addCleanup(stop)
        self.base = f"http://127.0.0.1:{srv.server_address[1]}"

    def req(self, path, method="GET", body=None, peer=AGENT_IP, headers=None, form=None, signed_in=True):
        h = {"X-Broker-Peer": peer} if peer else {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        if signed_in and peer == OWNER_IP and not path.startswith(("/v1/", "/login", "/logout", "/pair/")):
            h["Cookie"] = "__Secure-vk-console=fixture-web"
        h.update(headers or {})
        return call(self.base + path, method, h, data)

    def test_github_authorization_requires_internal_proof(self):
        self.start()
        rpc = self.srv.ctx["approval_rpc"] = mock.Mock(return_value=(200, {"state":"authorized"}))
        path = "/v1/github-authorize"
        data = dict(peer=AGENT_IP, route="demo", bundle="contribute")
        self.assertEqual(self.req(path, "POST", data)[0], 403)
        rpc.assert_not_called()
        status, _, raw = self.req(path, "POST", data, headers={"X-Broker-Loopback": SECRET})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"state":"authorized"})
        rpc.assert_called_once_with(dict(op="github-authorize", peer=AGENT_IP,
                                         body=dict(route="demo", bundle="contribute")))

    def test_web_entry_and_approval_links_require_login(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        ctx["approval_rpc"] = mock.Mock()
        for path in ("/", "/approve/" + "a"*40, "/access/r_abcdefghij", "/oauth/start/r_abcdefghij"):
            proof = broker_entry.approval_rpc.proof(key, "GET", path, OWNER_IP)
            status, headers, _ = self.req(path, peer=OWNER_IP, signed_in=False,
                                          headers={broker_entry.approval_rpc.HEADER: proof})
            self.assertEqual(status, 303)
            target = path[1:] if path.startswith(("/approve/", "/access/")) else "inbox"
            self.assertEqual(headers["Location"], "/entry/login?next=" + target)
        for path in ("/submit", "/replace", "/ignore", "/remove", "/remove-key", "/ignore-similar",
                     "/ignore-expired", "/oauth-app", "/approve/" + "a"*40):
            proof = broker_entry.approval_rpc.proof(key, "POST", path, OWNER_IP)
            status, _, body = self.req(path, "POST", peer=OWNER_IP, signed_in=False,
                headers={broker_entry.approval_rpc.HEADER: proof}, form={"token":ctx["page_token"]})
            self.assertEqual(status, 403)
            self.assertIn(b"Your changes were not submitted", body)
        ctx["approval_rpc"].assert_not_called()

    def test_external_link_resumes_existing_session_without_another_code(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = ctx["approval_rpc"] = mock.Mock(return_value=(200, {"signed_in":True}))
        path = "approve/" + "b"*40
        headers = {broker_entry.approval_rpc.HEADER: broker_entry.approval_rpc.proof(key,"GET","/login",OWNER_IP),
                   "Sec-Fetch-Site":"cross-site"}
        status, _, page = self.req("/login?next=" + path, peer=OWNER_IP, headers=headers)
        self.assertEqual(status, 200)
        self.assertIn(("/entry/login?next=" + path + "&amp;resume=1").encode(), page)
        self.assertNotIn(b'name="password"', page)
        resumed = "/login?next=" + path + "&resume=1"
        self.assertIn(b'name="password"', self.req(resumed, peer=OWNER_IP, headers=headers)[2])
        rpc.assert_not_called()
        headers.update({"Sec-Fetch-Site":"same-origin", "Cookie":"__Secure-vk-console=demo"})
        status, result, _ = self.req(resumed, peer=OWNER_IP, headers=headers)
        self.assertEqual((status, result["Location"]), (303, "/entry/" + path))
        self.assertNotIn("Set-Cookie", result)
        rpc.assert_called_once_with(dict(op="console-check", peer=OWNER_IP, session="demo"))

    def test_oauth_callback_refuses_expired_initiating_session(self):
        self.start()
        ctx = self.srv.ctx
        ctx["oauth_pending"]["fixture"] = dict(who="laptop", until=self.now + 100, console_session="old")
        rpc = ctx["approval_rpc"] = mock.Mock(return_value=(200, {"signed_in":False}))
        with mock.patch.object(ctx["entry"].oauth, "finish") as finish:
            result = self.req("/oauth/callback?state=fixture&code=unused", peer=OWNER_IP, signed_in=False)
            self.assertEqual(result[0], 403)
            self.assertIn(b"Session expired", result[2])
            rpc.assert_called_once_with(dict(op="console-check", peer=OWNER_IP, session="old"))
            finish.assert_not_called()

    def test_nothing_waiting_shows_the_empty_state_once(self):
        self.start()
        self.srv.ctx["approval_rpc"] = mock.Mock(return_value=(200, []))
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertEqual(page.count('<h2 id="empty-title">Nothing is waiting</h2>'), 1)
        self.assertIn('<svg viewBox="0 0 24 24" aria-hidden="true">', page)  # the icon is decoration
        self.assertNotIn("<h2>Credential requests</h2>", page)
        self.assertIn("Sign out", page)

    def test_approval_outage_never_reports_empty_queue(self):
        self.start()
        self.srv.ctx["approval_rpc"] = mock.Mock(side_effect=OSError)
        status, _, page = self.req("/", peer=OWNER_IP)
        self.assertEqual(status, 200)
        self.assertIn(b"Could not load route and tool approvals", page)
        self.assertIn(b"Refresh requests", page)
        self.assertNotIn(b"Nothing is waiting", page)

    def assert_styles_allowed(self, headers, body):
        policy = headers["Content-Security-Policy"]
        allowed = policy.split("style-src ", 1)[1].split(";", 1)[0].split()
        self.assertNotIn("'unsafe-inline'", allowed)
        styles = re.findall(rb"<style>(.*?)</style>", body, re.S)
        self.assertTrue(styles)
        for css in styles:
            digest = base64.b64encode(hashlib.sha256(css).digest()).decode()
            self.assertIn(f"'sha256-{digest}'", allowed)

    def test_workload_policy_rpc_and_console(self):
        self.start()
        ctx = self.srv.ctx
        rpc = broker_entry.approval_rpc
        key = ctx["approval_front"] = b"test-front"
        path = "/v1/workload-check"
        body = dict(method="GET",route="local/reports")
        ctx["approval_rpc"] = mock.Mock(return_value=(200,"a"*64))
        self.assertEqual(self.req(path,"POST",peer=AGENT_IP,body=body)[0],403)
        ctx["approval_rpc"].assert_not_called()
        headers = {rpc.HEADER:rpc.proof(key,"POST",path,AGENT_IP)}
        self.assertEqual(self.req(path,"POST",peer=AGENT_IP,headers=headers,body=body)[0],200)
        ctx["approval_rpc"].assert_called_once_with(dict(op="workload-check",peer=AGENT_IP,body=body))
        headers = {rpc.HEADER:rpc.proof(key,"GET","/workloads",OWNER_IP), "Cookie":"__Secure-vk-console=fixture"}
        signed_in = (200,{"signed_in":True})
        ctx["approval_rpc"].side_effect = [signed_in,(200,dict(agents={},routes=[],history=[])),signed_in]
        status,response_headers,page = self.req("/workloads",peer=OWNER_IP,headers=headers)
        self.assertEqual(status,200)
        self.assertIn(b"Agent access",page)
        self.assert_styles_allowed(response_headers, page)
        headers[rpc.HEADER] = rpc.proof(key,"POST","/workloads",OWNER_IP)
        self.assertEqual(self.req("/workloads","POST",peer=OWNER_IP,headers=headers,form={"action":"start"})[0],403)

    def test_settings_owner_gate_csrf_and_static_assets(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc

        def visit(peer=OWNER_IP, signed=True, form=None):
            method = "POST" if form else "GET"
            proof = rpc.proof(key, method, "/settings", peer)
            return self.req("/settings", method, peer=peer, signed_in=signed,
                            form=form, headers={rpc.HEADER: proof})

        data = dict(minutes=10, action="logout", zone="UTC", recovery=False, passkey=False,
                    supported=True, devices=[
                        dict(name="laptop", browser="Firefox", first=1700000000, current=True, active=True)])
        worker = ctx["approval_rpc"] = mock.Mock(return_value=(200, data))
        self.assertEqual(self.req("/settings", peer=OWNER_IP)[0], 403)
        self.assertEqual(visit(AGENT_IP)[0], 403)
        self.assertEqual(visit(signed=False)[1]["Location"], "/entry/login?next=settings")
        self.assertEqual(visit(form={"action": "pair", "token": "wrong"})[0], 403)
        worker.assert_not_called()
        status, headers, page = visit()
        self.assertEqual(status, 200)
        self.assert_styles_allowed(headers, page)
        for text in ("Session timeout", "Time zone", "Current session", "Two-step login",
                     "Change password", "Passkey", "Recovery code", "Confirm new password"):
            self.assertIn(text.encode(), page)
        for script in re.findall(rb"<script>(.*?)</script>", page, re.S):
            digest = base64.b64encode(hashlib.sha256(script).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", headers["Content-Security-Policy"])
        token = re.search(rb'name="token" value="([0-9a-f]+)">\s*<input type="hidden" name="action"', page)[1].decode()
        worker.return_value = (200, {"updated": True})
        status, headers, _ = visit(form={"token": token, "action": "password"})
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        self.assertIn("/login", headers["Location"])

    def test_home_owner_gate_and_summary(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        def visit(peer=OWNER_IP, signed=True, method="GET"):
            headers = {rpc.HEADER:rpc.proof(key,method,"/home",peer)}
            return self.req("/home",method,peer=peer,headers=headers,signed_in=signed)
        ctx["approval_rpc"] = mock.Mock()
        self.assertEqual(self.req("/home",peer=OWNER_IP)[0],403)
        self.assertEqual(visit(AGENT_IP)[0],403)
        status, headers, _ = visit(signed=False)
        self.assertEqual(status,303)
        self.assertEqual(headers["Location"],"/entry/login?next=home")
        self.assertEqual(visit(method="POST")[0],405)
        ctx["approval_rpc"].assert_not_called()
        request = ctx["store"].create("example-key","local","","password","private-purpose",False)
        ctx["store"].mark_suspect("example-key","local",True)
        proposal = dict(id="a"*40,node="devbox",spec=dict(name="files",upstream="hidden-origin"),expires=self.now+1200)
        job = dict(id="b"*32,kind="health",state="pending",source="builder",target="runner",expires=self.now+300)
        sessions = dict(now=self.now,rows=[dict(node="builder",seen=self.now,method="claude.ai",
                                              expiry=self.now-1,allowed_until=0),
                                          dict(node="runner",seen=self.now-920,method="claude.ai",expiry=self.now-1)])
        values = {"owner-jobs":dict(jobs=[job],history=[]), "native-sessions":sessions,
                  "pending":dict(items=[proposal],total=1)}
        def answer(msg, **kw):
            self.assertEqual(msg["session"],"fixture-web")
            self.assertEqual(msg["peer"],OWNER_IP)
            if msg["op"] == "pending":
                self.assertTrue(msg["overview"])
            return (200,values[msg["op"]]) if msg["op"] in values else (503,"unavailable")
        ctx["approval_rpc"].side_effect = answer
        status,headers,body = visit()
        self.assertEqual(status,200)
        self.assertIn("no-store",headers["Cache-Control"])
        self.assert_styles_allowed(headers, body)
        page = body.decode()
        self.assertIn('href="/entry/home" aria-current="page"',page)
        self.assertLess(page.index("#job-"+job["id"]),page.index("/approve/"+proposal["id"]))
        self.assertLess(page.index("/approve/"+proposal["id"]),page.index("Claude login expired"))
        self.assertIn("#credential-"+request.id,page)
        self.assertEqual(page.count("example-key"),1)
        self.assertIn("/sessions#machine-builder",page)
        self.assertNotIn("#machine-runner",page)
        self.assertIn("1 of 2 reports current",page)
        for hidden in ("fixture-web","private-purpose","hidden-origin",'name="value"','action="/entry/jobs"'):
            self.assertNotIn(hidden,page)
        values.pop("native-sessions")
        self.assertIn(b"Session reports unavailable",visit()[2])
        ctx["approval_rpc"].side_effect = None
        ctx["approval_rpc"].return_value = (403,"expired")
        status,_,body = visit()
        self.assertEqual(status,403)
        self.assertNotIn(b"example-key",body)

    def test_home_connection_reviews_and_session_reports(self):
        from broker.brokerlib import home
        now = 5000
        sessions = dict(now=now,rows=[dict(node="runner",seen=now,method="none"),
                                      dict(node="old",seen=now-900,method="none"),
                                      dict(node="worker",seen=now,method="claude.ai",expiry=now+3600)])
        proposals = dict(items=[],total=0)
        jobs = dict(history=[],jobs=[
            dict(id="c"*32,source="runner",target="worker",kind="connection",scope="notice",
                 state="pending",expires=now+60),dict(state="approved")])
        data = home.overview(now,[],proposals,jobs,sessions,[])
        self.assertEqual(data["summaries"][1],"1 pending · 1 active")
        self.assertEqual([a.href for a in data["approvals"]],["/#job-"+"c"*32])
        self.assertIn("notice",data["approvals"][0].detail)
        self.assertEqual(data["summaries"][0],"1 approval · 0 credentials")
        self.assertEqual([i.title for i in data["issues"] if i.href.startswith("/sessions")],
                         ["runner","worker"])

    def test_stale_sign_in_forms_and_timeout_respect_a_valid_session(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        worker = ctx["approval_rpc"] = mock.Mock(return_value=(200, {"signed_in": True}))
        target = "approve/" + "a"*40
        login = "/login?next=" + target

        def visit(url, form=None, signed=True):
            method = "POST" if form else "GET"
            headers = {rpc.HEADER: rpc.proof(key, method, "/login", OWNER_IP)}
            if signed:
                headers["Cookie"] = "__Secure-vk-console=demo"
            return self.req(url, method, peer=OWNER_IP, headers=headers, form=form, signed_in=False)

        first = visit(login + "&resume=1", signed=False)[2]
        csrf = re.search(rb'name="token" value="([0-9a-f]+)"', first)[1].decode()
        # Another tab finished verification before this tab's timer fired or form was sent.
        for form in (None, dict(token=csrf, password="stale"), dict(token=csrf, challenge="used", code="123456")):
            with self.subTest(fields=list(form or {})):
                worker.reset_mock()
                status, headers, page = visit(login if form else login + "&locked=1&timeout=1", form)
                worker.assert_called_once_with(dict(op="console-check", peer=OWNER_IP, session="demo"))
                self.assertNotIn("Set-Cookie", headers)
                self.assertNotIn(b'name="password"', page)
                if form:
                    self.assertEqual((status, headers["Location"]), (303, "/entry/" + target))
                else:
                    self.assertEqual(status, 200)
                    self.assertIn(('/entry/' + target).encode(), page)
                    self.assertNotIn(b'http-equiv="refresh"', page)
        worker.reset_mock()
        self.assertEqual(visit(login, dict(token="wrong", password="stale"))[0], 403)
        worker.assert_not_called()
        worker.return_value = (200, {"signed_in": False})
        expired = visit(login + "&locked=1&timeout=1")[2]
        self.assertIn(b'name="password"', expired)
        self.assertIn(b'Session locked', expired)

    def test_home_login_returns_to_home(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        headers = {rpc.HEADER:rpc.proof(key,"GET","/login",OWNER_IP)}
        status,_,page = self.req("/login?next=home",peer=OWNER_IP,headers=headers,signed_in=False)
        self.assertEqual(status,200)
        self.assertIn(b'action="/entry/login?next=home"',page)
        self.assertIn(b'name="password"',page)
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"signed_in":True}))
        headers["Cookie"] = "__Secure-vk-console=demo"
        status,result,_ = self.req("/login?next=home",peer=OWNER_IP,headers=headers)
        self.assertEqual((status,result["Location"]),(303,"/entry/home"))

    def test_home_empty_partial_and_expired(self):
        from broker.brokerlib import home
        self.start()
        ctx = self.srv.ctx
        with mock.patch.object(ctx["entry"],"vault",return_value=([],{})):
            self.assertFalse(list(home.credentials(ctx,self.now,[])))
        args = dict(approvals=[],issues=[],extra=0,now=self.now,summaries=["a","b","c"],history=[])
        self.assertIn("Nothing needs your attention",home.render("/entry","token",**args,errors=[]))
        with mock.patch.object(ctx["entry"],"vault",return_value=None):
            errors = []
            self.assertFalse(list(home.credentials(ctx,self.now,errors)))
            self.assertTrue(errors)
            self.assertNotIn("Nothing needs your attention",home.render("/entry","token",**args,errors=errors))
        ctx["store"].mark_suspect("old-key","local",True)
        def vault(org):
            return (["old-key"],{"old-key":"2001-01-01"}) if org=="local" else ([],{})
        with mock.patch.object(ctx["entry"],"vault",side_effect=vault):
            issues = list(home.credentials(ctx,self.now,[]))
            self.assertEqual([i.href for i in issues],["/#expired"])
        args["issues"] = [home.Task("<name>","detail","/connections",self.now+30)] * 6
        html = home.render("/entry","token",**args,errors=[])
        self.assertIn("Show 1 more",html)
        self.assertIn("&lt;name&gt;",html)
        self.assertNotIn("<name>",html)

    def test_conditional_entry_is_org_scoped_and_never_replaces(self):
        self.start(local_names=["cert"])
        path = "/v1/requests/if-missing"
        body = dict(org="local", name="cert", field="notes", purpose="service certificate")
        def send(**changes):
            return self.req(path, "POST", body={**body, **changes})
        self.assertEqual(json.loads(send()[2]), {"status": "exists"})
        self.assertEqual(send(replace=True)[0], 400)
        self.assertEqual(send(encode="basic")[0], 400)
        self.assertFalse(self.srv.ctx["store"].pending())
        status, _, raw = send(org="infra")
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(raw)["field"], "notes")
        self.assertEqual(send(org="infra")[2], raw)
        self.assertEqual(send(org="infra", field="password")[0], 409)
        self.infra.names = None
        self.assertEqual(send(org="infra", name="unknown")[0], 503)
        self.assertEqual(len(self.srv.ctx["store"].pending()), 1)
        self.infra.names = []
        self.srv.ctx["store"].set_status(json.loads(raw)["id"], "removed")
        self.assertEqual(send(org="infra")[0], 409)
        self.assertFalse(self.srv.ctx["store"].pending())

    def test_ssh_credential_handoff_only_after_authorization_and_confirmed_absence(self):
        self.start(local_names=["operator"])
        ctx = self.srv.ctx
        ctx["agent_nodes"].add("devbox")
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        path = "/v1/jobs"
        body = dict(action="request", target="lab", kind="ssh", scope="health")
        headers = {rpc.HEADER: rpc.proof(key, "POST", path, AGENT_IP)}
        def send():
            return self.req(path, "POST", headers=headers, body=body)
        worker = ctx["approval_rpc"] = mock.Mock(return_value=(403, "denied"))
        with mock.patch.object(ctx["entry"], "_loopback", side_effect=AssertionError):
            self.assertEqual(send()[0], 403)
        spec = dict(org="local", item="operator", binding="bound", worker="ops")
        job = dict(state="pending", id="a"*32)
        worker.side_effect = [(200, spec), (200, job)]
        self.assertEqual(json.loads(send()[2]), job)
        self.assertEqual(worker.call_args.args[0]["ssh_binding"], "bound")
        self.assertFalse(ctx["store"].pending())
        worker.side_effect = None
        worker.return_value = (200, spec)
        with mock.patch.object(ctx["entry"], "_loopback", side_effect=OSError):
            self.assertEqual(send()[0], 503)
        self.assertFalse(ctx["store"].pending())
        self.local.names = []
        for item, method, field in (("operator", "password", "password"), ("identity/notes", "key", "notes")):
            spec["item"] = item
            answer = json.loads(send()[2])
            self.assertEqual(answer, json.loads(send()[2]))
            rid = answer["credential_id"]
            self.assertEqual(answer, dict(state="needs-entry", method=method, credential_id=rid))
            r = ctx["store"].get(rid)
            self.assertEqual((r.name, r.field, r.replace), (item.split("/")[0], field, False))
            self.assertEqual(worker.call_args.args[0]["op"], "ssh-prepare")
        self.assertEqual(len(ctx["store"].pending()), 2)

    def test_unified_machine_inbox_and_decision(self):
        self.start()
        ctx = self.srv.ctx
        ctx["agent_nodes"].add("devbox")
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        rid = "a"*32
        def signed(path, peer, **kw):
            headers = {rpc.HEADER:rpc.proof(key,"POST",path,peer), "Cookie":"__Secure-vk-console=fixture"}
            return self.req(path,"POST",peer=peer,headers=headers,**kw)
        ctx["approval_rpc"] = mock.Mock(return_value=(200,{"id":rid}))
        request = dict(action="request",target="other",kind="health")
        self.assertEqual(self.req("/v1/jobs","POST",peer=AGENT_IP,body=request)[0],403)
        self.assertEqual(signed("/v1/jobs",OWNER_IP,body=request)[0],403)
        self.assertEqual(signed("/jobs",AGENT_IP,form={"action":"approve"})[0],403)
        ctx["approval_rpc"].assert_not_called()
        self.assertEqual(signed("/v1/jobs",AGENT_IP,body=request)[0],200)
        ctx["approval_rpc"].assert_called_once_with(dict(op="agent-jobs",peer=AGENT_IP,body=request))
        claim = dict(action="ssh-claim")
        self.assertEqual(signed("/v1/jobs",AGENT_IP,body=claim)[0],403)
        ctx["agent_nodes"].remove("devbox")
        ctx["ssh_workers"].add("devbox")
        self.assertEqual(signed("/v1/jobs",AGENT_IP,body=request)[0],403)
        self.assertEqual(signed("/v1/jobs",AGENT_IP,body=claim)[0],200)
        ctx["ssh_workers"].remove("devbox")
        ctx["agent_nodes"].add("devbox")
        signed_in = (200,{"signed_in":True})
        row = dict(id=rid,kind="health",scope="",state="pending",size=0,interval=0,result="",
                   source="devbox",target="other",expires=self.now+1800)
        route = dict(id="b"*40,node="devbox",spec=dict(name="reports",upstream="https://example.org"))
        active = {**row, "id":"c"*32, "state":"approved"}
        ctx["approval_rpc"].side_effect = [signed_in,(200,[route]),(200,dict(jobs=[active,row],history=[]))]
        status,_,body = self.req("/",peer=OWNER_IP,headers={"Cookie":"__Secure-vk-console=fixture"})
        self.assertEqual(status,200)
        self.assertIn(b"Machine health",body)
        self.assertIn(b"API route reports",body)
        self.assertLess(body.index(b"Approve once"), body.index(b"API route reports"))
        self.assertLess(body.index(b"API route reports"), body.index(b"Confirm revocation"))
        self.assertIn(b'<details><summary>Revoke access</summary>', body)
        self.assertNotIn(b"fixture",body)
        token = re.search(rb'action="/entry/jobs"><input type="hidden" name="token" value="([a-f0-9]+)"',body)[1].decode()
        self.assertIn(f'id="job-{rid}"'.encode(), body)
        ctx["approval_rpc"].side_effect = [signed_in,(200,dict(jobs=[active,row],history=[]))]
        path = "/connections"
        headers = {rpc.HEADER:rpc.proof(key,"GET",path,OWNER_IP), "Cookie":"__Secure-vk-console=fixture"}
        status,_,page = self.req(path,peer=OWNER_IP,headers=headers)
        self.assertEqual(status,200)
        self.assertEqual(page.count(b"From devbox"),1)
        self.assertIn(f'href="/entry/#job-{rid}"'.encode(),page)
        self.assertIn(b"Needs review",page)
        ctx["approval_rpc"].side_effect = [signed_in,signed_in,(200,{"state":"approved"})]
        self.assertEqual(signed("/jobs",OWNER_IP,form=dict(id=rid,action="reject",token=token))[0],403)
        status, headers, _ = signed("/jobs",OWNER_IP,form=dict(id=rid,action="approve",token=token))
        self.assertEqual(status,303)
        self.assertIn("result=Request+approved", headers["Location"])
        self.assertIn("&sig=", headers["Location"])
        ctx["approval_rpc"].assert_called_with(dict(op="owner-jobs",peer=OWNER_IP,session="fixture",
                                                    body=dict(id=rid,action="approve")))

    def test_owner_communication_request(self):
        self.start()
        ctx = self.srv.ctx
        key = ctx["approval_front"] = b"test-front"
        rpc = broker_entry.approval_rpc
        path = "/connections"
        def visit(peer=OWNER_IP, form=None):
            method = "POST" if form else "GET"
            headers = {rpc.HEADER:rpc.proof(key,method,path,peer), "Cookie":"__Secure-vk-console=fixture"}
            return self.req(path,method,peer=peer,headers=headers,form=form)
        signed = (200,{"signed_in":True})
        profile = dict(source="desk",target="worker",profile="announce",max_hours=8)
        ctx["approval_rpc"] = mock.Mock(side_effect=[
            signed,(200,dict(jobs=[],history=[],profiles=[profile])),signed,signed,(200,{"state":"pending"})])
        status,_,page = visit()
        self.assertEqual(status,200)
        self.assertIn(b'after approval',page)
        self.assertNotIn(b'announce/24',page)
        token = re.search(rb'action="/entry/connections"><input type="hidden" name="token" value="([a-f0-9]+)"',page)[1]
        self.assertEqual(visit(form=dict(choice="announce/1",token="stale"))[0],403)
        form = dict(choice="announce/8",token=token.decode())
        self.assertEqual(visit(peer=AGENT_IP,form=form)[0],403)
        self.assertEqual(visit(form=form)[0],303)
        ctx["approval_rpc"].assert_called_with(dict(op="owner-jobs",peer=OWNER_IP,session="fixture",
            body=dict(action="connect",profile="announce",hours=8)))
        ctx["approval_rpc"].side_effect = [(200,{"signed_in":False})]
        self.assertNotEqual(visit(form=form)[0],200)
        self.assertEqual(ctx["approval_rpc"].call_args.args[0]["op"],"console-check")

    def test_native_reports_and_session_owner_page(self):
        self.start()
        ctx = self.srv.ctx
        ctx["agent_nodes"].add("devbox")
        key = ctx["approval_front"] = b"test-front"
        ctx["approval_rpc"] = mock.Mock(return_value=(200,dict(now=self.now,rows=[])))
        rpc = broker_entry.approval_rpc
        def signed(path,peer,method="GET",**kwargs):
            headers = {rpc.HEADER:rpc.proof(key,method,path.split("?")[0],peer),**kwargs.pop("headers",{})}
            return self.req(path,method,peer=peer,headers=headers,signed_in=False,**kwargs)
        page = "/sessions"
        api = "/v1/native-session"
        self.assertEqual(self.req(page,peer=OWNER_IP)[0],403)
        self.assertEqual(signed(page,AGENT_IP)[0],403)
        self.assertEqual(signed(api,OWNER_IP,"POST",body={})[0],403)
        self.assertEqual(signed(page,OWNER_IP,"POST",form={"action":"allow"})[0],403)
        ctx["approval_rpc"].assert_not_called()
        self.assertEqual(signed("/login",AGENT_IP)[0],403)
        self.assertEqual(signed("/connections",OWNER_IP)[0],303)
        status,headers,_ = signed(page,OWNER_IP)
        self.assertEqual((status,headers["Location"]),(303,"/entry/login?next=sessions"))
        status,headers,login = signed("/login",OWNER_IP)
        self.assertEqual(status,200)
        self.assertIn(b'name="password" type="password" autocomplete="current-password"', login)
        self.assertNotIn(b'name="code"', login)
        self.assertIn(b'viewBox="0 -74 336 104"', login)
        self.assert_styles_allowed(headers, login)
        script = re.search(rb"<script>(.*?)</script>", login, re.S)[1]
        digest = base64.b64encode(hashlib.sha256(script).digest()).decode()
        self.assertIn("'sha256-" + digest + "'", headers["Content-Security-Policy"])
        token = re.search(rb'name="token" value="([0-9a-f]+)"',login)[1].decode()
        self.assertEqual(signed("/login",OWNER_IP,"POST",form={"code":"123456"})[0],403)
        ctx["approval_rpc"].assert_not_called()
        self.assertEqual(signed("/login",OWNER_IP,"POST",form={"token":token,"code":"123456"})[0],403)
        ctx["approval_rpc"].assert_not_called()
        ctx["approval_rpc"].return_value = (403, rpc.WRONG_PASSWORD)
        status, headers, retry = signed("/login",OWNER_IP,"POST",form={"token":token,"password":"invalid-fixture"})
        self.assertEqual(status, 403)
        self.assertNotIn("Set-Cookie", headers)
        self.assertIn(b'aria-describedby="password-error"', retry)
        self.assertNotIn(b"invalid-fixture", retry)
        challenge = "f" * 64
        ctx["approval_rpc"].return_value = (200, {"challenge":challenge})
        status, headers, verify = signed("/login",OWNER_IP,"POST",form={"token":token,"password":"fixture-only"})
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn(b"fixture-only", verify)
        self.assertNotIn("fixture-only", self.audit.getvalue())
        self.assertIn(b'class="code"', verify)
        self.assertIn(b'name="challenge"', verify)
        for code, reason in ((403, rpc.WRONG_CODE), (403, rpc.USED_CODE), (429, rpc.TOO_MANY)):
            ctx["approval_rpc"].return_value = (code, reason)
            status, headers, retry = signed("/login?next=sessions",OWNER_IP,"POST",
                                           form={"token":token,"challenge":challenge,"code":"654321"})
            self.assertEqual(status, code)
            self.assertNotIn("Set-Cookie", headers)
            self.assertIn(b'aria-describedby="password-error"' if code == 429 else b'aria-describedby="code-error"', retry)
            self.assertIn(b'action="/entry/login?next=sessions"', retry)
            self.assertNotIn(b'654321', retry)
        ctx["approval_rpc"].return_value = (200,{"session":"abc123"})
        status,headers,_ = signed("/login",OWNER_IP,"POST",form={"token":token,"challenge":challenge,"code":"123456"})
        self.assertEqual(status,303)
        for flag in ("Secure","HttpOnly","SameSite=Strict","Max-Age=600","Path=/entry"):
            self.assertIn(flag,headers["Set-Cookie"])
        cookie = {"Cookie":headers["Set-Cookie"].split(";")[0]}
        ctx["approval_rpc"].side_effect = [(200,{"signed_in":True}),(200,dict(now=self.now,rows=[]))]
        status,headers,body = signed(page,OWNER_IP,headers=cookie)
        ctx["approval_rpc"].side_effect = None
        self.assertNotIn(b"abc123",body)
        self.assertNotIn("abc123",self.audit.getvalue())
        self.assertNotIn("123456",self.audit.getvalue())
        self.assertIn(b"Sign out",body)
        cleared = signed("/logout",OWNER_IP,"POST",headers=cookie,form={"token":token})
        self.assertIn("Max-Age=0",cleared[1]["Set-Cookie"])
        self.assertEqual(status,200)
        self.assertIn(b"Claude sessions",body)
        self.assertEqual(headers["Cache-Control"],"no-store")
        report = {"method":"claude.ai","expiry":0}
        ctx["approval_rpc"].return_value = (200,{"allowed":False,"until":0,"now":self.now})
        self.assertEqual(signed(api,AGENT_IP,"POST",body=report)[0],200)
        ctx["approval_rpc"].assert_called_with(dict(peer=AGENT_IP,op="native-report",report=report))

    def test_owner_pairing_page_and_confirmation(self):
        self.start()
        ctx = self.srv.ctx
        rpc = broker_entry.approval_rpc
        key = b"synthetic front key"
        ctx["approval_front"] = key
        ctx["approval_rpc"] = mock.Mock(return_value=(200, "synthetic-uri"))
        ctx["qr_png"] = mock.Mock(return_value=b"test-png")
        rid = "a" * 40
        path = "/pair/" + rid

        def signed(peer, method="GET", **kw):
            headers = {rpc.HEADER: rpc.proof(key, method, path, peer)}
            return self.req(path, method, peer=peer, headers=headers, **kw)

        self.assertEqual(self.req(path, peer=OWNER_IP)[0], 403)
        self.assertEqual(signed(AGENT_IP)[0], 403)
        ctx["approval_rpc"].assert_not_called()
        status, headers, body = signed(OWNER_IP)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn(b"data:image/png;base64,", body)
        self.assertNotIn(b"synthetic-uri", body)
        ctx["qr_png"].assert_called_once_with("synthetic-uri")
        self.assertNotIn(b'class="timer"', body)  # a worker that sends no time limit: no countdown
        self.assertNotIn(b'name="reject"', body)  # pairing starts at the console: there is nothing to reject
        ctx["approval_rpc"].return_value = (200, {"uri": "synthetic-uri", "expires": self.now + 420})
        body = signed(OWNER_IP)[2]
        self.assertIn(b'data-left="420" data-lead="This link expires in " data-over="This link has expired">This link expires in 7:00</span>', body)
        self.assertNotIn(b"synthetic-uri", body)
        ctx["approval_rpc"].return_value = (200, "synthetic-uri")
        token = re.search(rb'name="token" value="([0-9a-f]+)"', body)[1].decode()
        self.assertEqual(signed(OWNER_IP, "POST", form={"code": "123456"})[0], 403)
        ctx["approval_rpc"].return_value = (200, "Authenticator paired\nThis device can now approve requests.")
        result = signed(OWNER_IP, "POST", form={"code": "123456", "token": token})
        # The whole page is the answer: the result is the heading, under a drawn tick, with one way on.
        self.assertIn(b'<main class="seal">\n<h1>Authenticator paired</h1>', result[2])
        self.assertIn(b'<svg class="mark" viewBox', result[2])
        self.assertIn(b'<p>This device can now approve requests.</p><a class="button" href="/entry/">Done</a>', result[2])
        ctx["approval_rpc"].assert_called_with(dict(peer=OWNER_IP, op="pair-confirm", id=rid, code="123456"))
        self.assertNotIn(rid, self.audit.getvalue())
        self.assertNotIn("123456", self.audit.getvalue())

    def test_join_review_page_names_the_route_and_its_machines(self):
        self.start()
        ctx = self.srv.ctx
        rpc = broker_entry.approval_rpc
        key = b"synthetic front key"
        ctx["approval_front"] = key
        spec = {"join": "motion", "org": "local", "item": "motion-api-key", "upstream": "https://motion.example.com",
                "auth": "Basic {}", "auth_header": "Authorization", "methods": ["POST"], "paths": ["/graphql"],
                "nodes": ["devbox"]}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "worker", "spec": spec, "state": "pending"}))
        path = "/approve/" + "b" * 40
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("asks to join route", "local/motion-api-key", "Already used by", "Basic (stored value)",
                     "Nothing else about the route changes", "Sign out"):
            self.assertIn(text, page)
        review = ctx["approval_rpc"].return_value
        signed_in = (200, {"signed_in": True})
        ctx["approval_rpc"].side_effect = [signed_in, review]
        headers = {rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP), "Cookie": "__Secure-vk-console=demo"}
        body = self.req(path, peer=OWNER_IP, headers=headers)[2]
        self.assertNotIn(b'name="code"', body)
        self.assertIn(b"Sign out", body)
        token = re.findall(rb'name="token" value="([0-9a-f]+)"', body)[-1].decode()
        headers[rpc.HEADER] = rpc.proof(key, "POST", path, OWNER_IP)
        ctx["approval_rpc"].side_effect = [(200, {"signed_in": False})]
        self.assertEqual(self.req(path, "POST", peer=OWNER_IP, headers=headers, form={"token":token})[0], 403)
        ctx["approval_rpc"].side_effect = [signed_in, (200, "Access approved")]
        self.assertEqual(self.req(path, "POST", peer=OWNER_IP, headers=headers, form={"token":token})[0], 200)
        ctx["approval_rpc"].assert_called_with(dict(op="approve", peer=OWNER_IP, session="demo", id="b"*40, lasts=0))
        self.assertEqual(broker_entry.auth_label("X-Api-Key", "{}"), "X-Api-Key header")
        self.assertEqual(broker_entry.auth_label("Authorization", "Bearer {}"), "Bearer token")
        self.assertEqual(broker_entry.auth_label("Authorization", "{}", "key"), "the query parameter key of the address")
        self.assertEqual(broker_entry.auth_label("Authorization", "github-app:12345/678"),
                         "Bearer token the broker fetches from GitHub for installation 678 of the app 12345; "
                         "the app's private key itself is never sent")
        self.assertEqual(broker_entry.auth_label("Authorization", "{}", "", "/bot{}"), "part of the address: /bot<key>")
        own = {"name": "monitor", "org": "local", "item": "dd-api-key", "upstream": "https://api.example.com",
               "auth_header": "DD-API-KEY", "also": {"DD-APPLICATION-KEY": "dd-app-key"}, "methods": ["GET"],
               "paths": ["/api"]}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "devbox", "spec": own, "state": "pending"}))
        shown = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("DD-API-KEY header", "Also sent", "<code>dd-app-key</code> in the DD-APPLICATION-KEY header"):
            self.assertIn(text, shown)
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "worker", "spec": spec, "state": "pending"}))
        self.assertEqual(
            broker_entry.auth_label("Authorization", "sigv4:us-east-1/aws-mcp@arn:aws:iam::123456789012:role/agent-mcp"),
            "AWS signature made by the broker as the role arn:aws:iam::123456789012:role/agent-mcp (aws-mcp in "
            "us-east-1); the stored key only fetches that role and is never sent to the service")
        self.assertEqual(broker_entry.auth_label("Authorization", "sigv4-key:auto/s3"),
                         "signature made by the broker with the stored key (s3 in auto), the way S3-compatible "
                         "storage takes it; the stored secret itself is never sent")
        spec = dict(spec, auth="basic", name="motion")
        del spec["join"], spec["auth_header"], spec["nodes"]
        ctx["approval_rpc"].return_value = (200, {"node": "worker", "spec": spec, "state": "pending"})
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        self.assertIn("Basic (stored value)", page)
        # Approved but not installed: what happened and what to run, no form.
        for state, text in (("recovery", "the next route you approve does that first"), ("failed", "Nothing else changed")):
            ctx["approval_rpc"].return_value = (200, {"node": "worker", "spec": spec, "state": state})
            page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
            for shown in ("Not installed", "<code>sudo valetkey-broker check local</code>", text):
                self.assertIn(shown, page)
            self.assertNotIn('name="code"', page)

    def test_a_bellhop_command_has_its_own_review_page_and_only_the_front_door_reaches_the_list(self):
        self.start()
        ctx = self.srv.ctx
        rpc = broker_entry.approval_rpc
        key = b"synthetic front key"
        ctx["approval_front"] = key
        spec = {"bellhop": "command", "tool": "vercel", "words": ["firewall", "overview"], "asker": "devbox",
                "why": "read <the> firewall state"}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "bellhop", "spec": spec, "state": "pending"}))
        path = "/approve/" + "c" * 40
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve a bellhop command", "<code>vercel firewall overview</code>", "no other machine",
                     "read &lt;the&gt; firewall state", "anything that touches the login", "Approve this command",
                     'name="lasts"', "Sign out", 'name="reject" value="1" formnovalidate>Reject</button>'):
            self.assertIn(text, page)
        self.assertNotIn("Broker adds the key", page)
        self.assertNotIn("project folder", page)
        # With the project folder: the title, a row of its own and the risk, where the decision is made.
        ctx["approval_rpc"].return_value = (200, {"node": "bellhop", "spec": dict(spec, words=["deploy"], project=True),
                                                  "state": "pending"})
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve a bellhop command with the project folder", "<dt>Project folder</dt>",
                     "such as .env and node_modules, stay on the agent machine",
                     '<p class="flag">The agent writes that folder.', "a login limited to this project"):
            self.assertIn(text, page)
        ctx["approval_rpc"].return_value = (200, {"node": "bellhop", "spec": spec, "state": "pending"})
        # Reject is the same form with the button's own name: no code goes to the worker.
        token = re.findall(r'name="token" value="([0-9a-f]+)"', page)[-1]
        self.assertNotIn('name="code"', page)
        ctx["approval_rpc"] = mock.Mock(side_effect=[(403, "the owner rejected this request")])
        status, _, body = self.req(path, "POST", peer=OWNER_IP, form={"token": token, "code": "123456", "lasts": "0"},
                                   headers={rpc.HEADER: rpc.proof(key, "POST", path, OWNER_IP)})
        self.assertEqual(status, 403)  # any other refusal is still its own page
        self.assertNotIn(b'id="code-error"', body)
        ctx["approval_rpc"] = mock.Mock()
        ctx["approval_rpc"].return_value = (200, "Request rejected\nNothing was opened by `<b>`.")
        result = self.req(path, "POST", peer=OWNER_IP, form={"reject": "1", "token": token, "code": "", "lasts": "0"},
                          headers={rpc.HEADER: rpc.proof(key, "POST", path, OWNER_IP)})
        self.assertIn(b"<h1>Request rejected</h1>", result[2])
        self.assertIn(b'<svg class="mark no" viewBox', result[2])  # a no gets no tick
        self.assertIn(b'<p>Nothing was opened by <b class="id">&lt;b&gt;</b>.</p>', result[2])  # names are escaped
        ctx["approval_rpc"].assert_called_with(dict(peer=OWNER_IP, op="reject", id="c" * 40, session="fixture-web"))
        ctx["approval_rpc"].return_value = (200, {"node": "bellhop", "spec": spec, "state": "rejected"})
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        self.assertIn('<span class="pill bad">Rejected</span>', page)
        self.assertNotIn('name="code"', page)  # decided: no form
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "bellhop", "spec": spec, "state": "pending"}))

        update = {"bellhop": "update", "tool": "vercel", "source": "npm:vercel", "from": "66.5.0", "to": "66.6.0",
                  "released": "2026-11-20"}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "bellhop", "spec": update, "state": "pending"}))
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve a tool update", "<code>npm:vercel</code>", "66.5.0", "66.6.0", "2026-11-20",
                     'href="https://www.npmjs.com/package/vercel/v/66.6.0"', "Approve this update", "Sign out"):
            self.assertIn(text, page)
        self.assertNotIn('name="lasts"', page)  # an update is one act, not access that lasts

        install = {"bellhop": "install", "tool": "vercel", "source": "npm:vercel", "asker": "devbox",
                   "why": "deploy <the> site", "fits": "project"}
        for fits, text in (("project", "whole project folder"), (None, "Not on ValetKey's list")):
            shown = dict(install, fits=fits) if fits else {k: v for k, v in install.items() if k != "fits"}
            ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "bellhop", "spec": shown, "state": "pending"}))
            page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
            for want in ("Approve installing a tool", "<code>npm:vercel</code>", "deploy &lt;the&gt; site",
                         'href="https://www.npmjs.com/package/vercel"', "Approve this install", "Sign out", text):
                self.assertIn(want, page)
            self.assertNotIn('name="lasts"', page)

        vault = dict(update, tool="vaultwarden", source="docker:vaultwarden/server", to="1.38.0")
        vault["from"] = "1.37.4"
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "valetkey-vault", "spec": vault, "state": "pending"}))
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve a vault update", "The vault valetkey-vault asks to update vaultwarden from 1.37.4 to 1.38.0",
                     'href="https://github.com/dani-garcia/vaultwarden/releases/tag/1.38.0"', "keeps a copy of its data",
                     "Approve this update", "Sign out"):
            self.assertIn(text, page)
        for text in ('name="lasts"', "npmjs", "bellhop"):
            self.assertNotIn(text, page)

        code = {"code": "bellhop", "repo": "example/valetkey", "from": "a" * 40, "to": "b" * 40, "count": 2,
                "titles": ["Fix <one>", "Add two"]}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "bellhop", "spec": code, "state": "pending"}))
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve a ValetKey update", "The bellhop bellhop asks to update its ValetKey code from aaaaaaa to bbbbbbb",
                     f'href="https://github.com/example/valetkey/compare/{"a" * 40}...{"b" * 40}"', f'<code>{"b" * 40}</code>',
                     "2 commits", "Fix &lt;one&gt;", "runs as root on the bellhop", "Approve this update", "Sign out"):
            self.assertIn(text, page)
        self.assertNotIn('name="lasts"', page)
        ctx["approval_rpc"].return_value = (200, {"node": "-", "state": "pending",
                                                  "spec": dict(code, code="broker", count=0, titles=[], **{"from": ""})})
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("The broker asks to update its ValetKey code from a version it does not know to bbbbbbb",
                     f'href="https://github.com/example/valetkey/tree/{"b" * 40}"'):
            self.assertIn(text, page)

        tools = {"mcp": "buffer", "org": "local", "upstream": "https://mcp.buffer.example",
                 "tools": {"create_post": "change", "delete_post": "delete", "get_stats": "read"}}
        diff = {"first": False, "total": 3, "added": {"delete_post": "delete", "get_stats": "read"},
                "removed": ["list_<posts>"], "changed": {"create_post": "change"}}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "-", "spec": tools, "state": "pending", "diff": diff}))
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        for text in ("Approve an MCP server&#x27;s tools" if False else "Approve an MCP server's tools",
                     "added 2 tools, 2 of which can change data, and removed 1", "<code>buffer</code>",
                     '<span class="chip">delete_post</span><span class="hint">Can change or delete (or not labelled)',
                     '<span class="chip">get_stats</span><span class="hint">Read only', "Label changed",
                     "list_&lt;posts&gt;", "refused until you approve it here", "Approve this tool list"):
            self.assertIn(text, page)
        self.assertNotIn('name="lasts"', page)
        first = dict(diff, first=True, added=tools["tools"], removed=[], changed={})
        ctx["approval_rpc"].return_value = (200, {"node": "-", "spec": tools, "state": "pending", "diff": first})
        page = self.req(path, peer=OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, OWNER_IP)})[2].decode()
        self.assertIn("lists 3 tools", page)
        self.assertNotIn("Label changed", page)

        # The read service's daily look comes in over loopback with the shared secret, and goes to the worker.
        seen = {"route": "buffer", "org": "local", "tools": tools["tools"]}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, "a" * 40))
        self.assertEqual(self.req("/v1/mcp-tools", "POST", seen, peer=AGENT_IP)[0], 403)
        self.assertEqual(self.req("/v1/mcp-tools", "POST", seen, peer=None, headers={"X-Broker-Loopback": "wrong"})[0], 403)
        ctx["approval_rpc"].assert_not_called()
        self.assertEqual(self.req("/v1/mcp-tools", "POST", seen, peer=None, headers={"X-Broker-Loopback": SECRET})[0], 204)
        ctx["approval_rpc"].assert_called_with(dict(op="tools-seen", **seen), timeout=10)
        ctx["approval_rpc"] = mock.Mock(side_effect=OSError)  # nobody paired yet: no worker
        self.assertEqual(self.req("/v1/mcp-tools", "POST", seen, peer=None, headers={"X-Broker-Loopback": SECRET})[0], 503)

        # Nobody hands the owner a link for an update or a tool list: the entry page lists what waits.
        waiting = [{"id": "e" * 40, "node": "bellhop", "spec": update},
                   {"id": "f" * 40, "node": "bellhop", "spec": spec},
                   {"id": "1" * 40, "node": "-", "spec": {"mcp": "buffer", "first": False, "total": 3, "added": 2,
                                                          "removed": 1, "can_change": 1}},
                   {"id": "2" * 40, "node": "-", "spec": {"mcp": "notes", "first": True, "total": 9, "added": 9,
                                                          "removed": 0, "can_change": 4}}]
        ctx["approval_rpc"] = mock.Mock(return_value=(200, waiting))
        page = self.req("/", peer=OWNER_IP)[2].decode()
        # A card like the others: the name as the heading, then the facts as rows.
        card = '<span class="name">{}</span></div><dl class="spec"><div><dt>{}</dt><dd>{}</dd></div>'
        for name, label, what in (("route buffer", "Tools", "2 added, 1 removed, 1 can change data"),
                                  ("route notes", "Tools", "9 to approve, 4 can change data"),
                                  ("bellhop", "Update", "vercel 66.5.0 to 66.6.0"),
                                  ("bellhop", "Requested by", "devbox")):
            self.assertIn(card.format(name, label, what), page)
        self.assertIn("<dt>Command</dt><dd><code>vercel firewall overview</code></dd>", page)
        # The card's main button; its label names the card, since every card says "Review".
        self.assertIn(f'<div class="actions"><a class="button" aria-label="Review bellhop" href="/entry/approve/{"e" * 40}">Review</a>', page)
        # Approvals wait and no key does: the list alone, no "Nothing is waiting" under it.
        self.assertNotIn("<h2>Credential requests</h2>", page)
        self.assertNotIn('id="empty-title"', page)
        self.assertNotIn("Nothing is waiting", page)
        ctx["approval_rpc"].assert_called_with(dict(peer=OWNER_IP, op="pending", session="fixture-web"), timeout=3)
        for answer in ((200, []), (403, "approver device required"), (200, "not a list")):
            ctx["approval_rpc"] = mock.Mock(return_value=answer)
            self.assertNotIn("Waiting for your approval", self.req("/", peer=OWNER_IP)[2].decode())
        ctx["approval_rpc"] = mock.Mock(side_effect=OSError)  # no worker: the page still loads
        status, _, body = self.req("/", peer=OWNER_IP)
        self.assertEqual((status, b"Waiting for your approval" in body), (200, False))

        grants = [{"id": "d" * 40, "tool": "vercel", "words": ["firewall", "overview"], "asker": "devbox", "until": 0}]
        grants = {"grants": grants, "updates": []}
        ctx["approval_rpc"] = mock.Mock(return_value=(200, grants))
        path = "/v1/bellhop-grants"
        self.assertEqual(self.req(path, peer=AGENT_IP)[0], 403)  # not through the front door
        proof = {rpc.HEADER: rpc.proof(key, "GET", path, AGENT_IP)}
        status, _, body = self.req(path, peer=AGENT_IP, headers=proof)
        self.assertEqual((status, json.loads(body)), (200, grants))
        ctx["approval_rpc"].assert_called_with(dict(peer=AGENT_IP, op="bellhop-grants"))  # the worker decides who may
        self.assertEqual(self.req(path, "POST", peer=AGENT_IP, body={},
                                  headers={rpc.HEADER: rpc.proof(key, "POST", path, AGENT_IP)})[0], 405)

    def test_owner_approves_exact_agent_proposal(self):
        from pathlib import Path
        from broker import approval_worker
        from broker.brokerlib.approvals import Approvals, Refused, totp
        from broker.brokerlib.routes import load_routes
        from broker.tests.test_approvals import SPEC

        self.start()
        routes = Path(self.write("routes.toml", '[security]\nagent_nodes=["devbox"]\n'))
        (routes.parent / "approved-routes.d").mkdir()
        ctx = self.srv.ctx
        install = mock.Mock(return_value=True)
        def store():
            return Approvals(self.path("approvals.sqlite"), bytes(range(32)), routes, self.path("entry.toml"),
                             install, clock=lambda: self.now)

        # Each test RPC has its own SQLite connection on the HTTP handler thread.
        # Share the same in-memory sessions as the long-running worker would.
        sessions, challenges = {}, {}
        def rpc(message, timeout=None):
            state = store()
            state.console_sessions, state.console_challenges = sessions, challenges
            try:
                return 200, approval_worker.dispatch(state, ctx["whois"], message, False)
            except Refused as e:
                return e.status, str(e)
            finally:
                state.db.close()

        ctx["approval_rpc"] = rpc
        ctx["approval_front"] = b"test-front"
        cookie = {}
        def call(path, peer, method="GET", **kwargs):
            proof = broker_entry.approval_rpc.proof(b"test-front", method, path.split("?")[0], peer)
            return self.req(path, method, peer=peer, signed_in=False,
                            headers={broker_entry.approval_rpc.HEADER: proof, **cookie, **kwargs.pop("headers", {})}, **kwargs)

        original = ctx["whois"].device
        def device(ip):
            return (*original(ip)[:2], "nTestCNTRL")
        self.enterContext(mock.patch.object(ctx["whois"], "device", device))
        state = store()
        self.addCleanup(state.db.close)
        ticket = state.open_pairing("laptop")
        seed = state.seed("laptop", ticket)
        state.pair("laptop", ticket, totp(seed, int(self.now) // 30))
        self.now += 30
        status, _, data = call("/v1/route-requests", AGENT_IP, "POST", body=SPEC)
        self.assertEqual(status, 201)
        path = "/approve/" + json.loads(data)["id"]
        self.assertEqual(call(path, AGENT_IP)[0], 403)
        import secrets
        password = secrets.token_hex(16)
        approval_worker.dispatch(state, None, dict(op="set-console-password", password=password), True)
        login = "/login?next=" + path[1:]
        self.assertEqual(call(path, OWNER_IP)[1]["Location"], "/entry" + login)
        # An embedded browser may omit Sec-Fetch-Site even on an external link.
        self.assertIn(b'&amp;resume=1', call(login, OWNER_IP)[2])
        password_page = call(login + "&resume=1", OWNER_IP)[2]
        csrf = re.search(rb'name="token" value="([0-9a-f]+)"', password_page)[1].decode()
        status, headers, second = call(login, OWNER_IP, "POST", form=dict(token=csrf,password=password))
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(call("/", OWNER_IP)[0], 303)
        challenge = re.search(rb'name="challenge" value="([0-9a-f]+)"', second)[1].decode()
        status, headers, _ = call(login, OWNER_IP, "POST",
            form=dict(token=csrf, challenge=challenge, code=totp(seed, int(self.now)//30)))
        finish = login + "&finish=1"
        self.assertEqual((status, headers["Location"]), (303, "/entry" + finish))
        # An embedded browser may omit the Strict cookie on the first redirect.
        # The retry starts a new navigation and never resubmits the code.
        status, retry_headers, retry = call(finish, OWNER_IP)
        self.assertEqual(status, 200)
        self.assert_styles_allowed(retry_headers, retry)
        self.assertEqual(retry_headers["Cache-Control"], "no-store")
        self.assertNotIn("Set-Cookie", retry_headers)
        self.assertIn(b'http-equiv="refresh"', retry)
        self.assertIn(("/entry" + login + "&amp;finish=1&amp;resume=1").encode(), retry)
        self.assertNotIn(b'name="password"', retry)
        resume = finish + "&resume=1"
        status, _, blocked = call(resume, OWNER_IP)
        self.assertEqual(status, 200)
        self.assertNotIn(b'http-equiv="refresh"', blocked)
        self.assertNotIn(b'name="password"', blocked)
        self.assertIn(b'cookies', blocked)
        self.assertIn(('/entry' + path).encode(), blocked)
        cookie["Cookie"] = headers["Set-Cookie"].split(";")[0]
        for url in (finish, resume):
            status, resumed, _ = call(url, OWNER_IP)
            self.assertEqual((status, resumed["Location"]), (303, "/entry" + path))
            self.assertNotIn("Set-Cookie", resumed)
        self.assertEqual(call("/", OWNER_IP)[0], 200)
        # A longer timeout applies on the next sign-in. Proposal deadlines are independent.
        settings = call("/settings", OWNER_IP)[2]
        settings_csrf = re.search(rb'name="token" value="([0-9a-f]+)">\s*<input type="hidden" name="action"',
                                  settings)[1].decode()
        status, _, _ = call("/settings", OWNER_IP, "POST", form=dict(
            token=settings_csrf, action="preferences", minutes="15", mode="lock", zone="Asia/Tokyo"))
        self.assertEqual(status, 303)
        settings = call("/settings", OWNER_IP)[2]
        self.assertIn(b"JST", settings)
        self.assertIn(b'next=settings&amp;locked=1', settings)
        status, _, recovery = call("/settings", OWNER_IP, "POST",
                                   form=dict(token=settings_csrf, action="recover", current=password))
        self.assertEqual(status, 200)
        backup = re.search(rb'<code>([a-f0-9-]{39})</code>', recovery)[1].decode()
        self.assertNotIn(backup.encode(), call("/settings", OWNER_IP)[2])
        status, _, page = call(path, OWNER_IP)
        self.assertEqual(status, 200)
        for value in (b"devbox", b"local/reports-api-key", b"https://reports.example.com", b"/v1/reports"):
            self.assertIn(value, page)
        def left(html):  # whole seconds: the proposal's limit is counted from a whole second
            return int(re.search(rb'data-left="(\d+)" data-lead="This link expires in " data-over="This link has expired">This link expires in 1', html)[1])
        self.assertIn(left(page), (899, 900))
        self.now += 61
        self.assertIn(left(call(path, OWNER_IP)[2]), (838, 839))
        install.assert_not_called()
        self.assertNotIn(b'name="code"', page)
        token = re.findall(rb'name="token" value="([0-9a-f]+)"', page)[-1].decode()
        self.assertIn(b'<select id="lasts" name="lasts"><option value="0">Until I remove it</option>'
                      b'<option value="3600">1 hour</option>', page)
        form = dict(token=token, upstream="https://ignored.example")
        for bad in ("60", "x", "-1"):  # only the listed durations; the code is not used up
            self.assertEqual(call(path, OWNER_IP, "POST", form=dict(form, lasts=bad))[0], 400, bad)
        response = call(path, OWNER_IP, "POST", form=dict(form, lasts="3600"))
        self.assertEqual(response[0], 200)
        self.assertIn(b'<h1>Access approved</h1>', response[2])
        self.assertIn(b'<p><b class="id">devbox</b> can use the route <b class="id">reports</b> for 1 hour.</p>', response[2])
        self.assertNotIn(b'<p class="hint">', response[2])
        route = load_routes(routes, self.now).api["reports"]
        self.assertEqual((route.upstream, route.until), (SPEC["upstream"], {"*": int(self.now) + 3600}))
        install.assert_called_once()
        self.assertIn("Max-Age=600", response[1]["Set-Cookie"])
        self.now += 599
        status, headers, page = call("/settings", OWNER_IP,
            headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(status, 200)
        self.assertIn(b'data-seconds="600"', page)
        self.assertIn("Max-Age=600", headers["Set-Cookie"])
        self.assertTrue(headers["Set-Cookie"].startswith(cookie["Cookie"]+";"))
        self.now += 599
        for passive in ({"Sec-Purpose":"prefetch"}, {"Purpose":"prefetch"}, {"Sec-Fetch-Mode":"cors"},
                        {"Sec-Fetch-Dest":"iframe"}, {"Sec-Fetch-Site":"cross-site"}):
            status, headers, page = call("/settings", OWNER_IP, headers=passive)
            self.assertEqual(status, 200)
            self.assertNotIn("Set-Cookie", headers)
            self.assertIn(b'data-seconds="1"', page)
        self.now += 1
        status, headers, _ = call("/", OWNER_IP)
        self.assertEqual(status, 303)
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(call(path, OWNER_IP, "POST", form=form)[0], 403)
        self.assertEqual(call("/submit", OWNER_IP, "POST", form={"token":ctx["page_token"]})[0], 403)
        second = call(login, OWNER_IP, "POST", form=dict(token=csrf, password=password))[2]
        self.assertIn(b"Use a recovery code", second)
        proof = re.search(rb'name="challenge" value="([0-9a-f]+)"', second)[1].decode()
        status, headers, _ = call(login, OWNER_IP, "POST", form=dict(token=csrf, challenge=proof, recovery=backup))
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=900", headers["Set-Cookie"])

    def test_owner_signs_in_to_a_service_and_the_token_is_stored_then_renewed(self):
        from broker.brokerlib import oauth
        from broker.tests.fake_oauth import FakeOAuth, local_fetch
        fake = FakeOAuth()
        self.addCleanup(fake.close)
        self.start()
        ctx = self.srv.ctx
        ctx["entry"].oauth = oauth.Client(local_fetch, ("http",))
        ask = {"name": "notes-oauth", "org": "local", "purpose": "notes MCP server"}
        for bad in ({"oauth": "ftp://x.example/mcp"}, {"oauth": 5}, {"oauth": fake.base + "/mcp", "encode": "basic"},
                    {"oauth": fake.base + "/mcp", "field": "notes"}):
            self.assertEqual(self.req("/v1/requests", "POST", dict(ask, **bad))[0], 400, bad)
        strict = oauth.Client()  # what the broker runs with: public https names only
        for address in ("http://mcp.example.com/mcp", "https://broker.test.ts.net/mcp", "https://10.0.0.1/mcp",
                        "https://mcp.example.com:8443/mcp", "https://u@mcp.example.com/", "https://printer.local/"):
            self.assertIsNotNone(strict.resource_problem(address), address)
        self.assertIsNone(strict.resource_problem("https://mcp.example.com/mcp"))
        status, _, body = self.req("/v1/requests", "POST", dict(ask, oauth=fake.base + "/mcp"))
        rid = json.loads(body)["id"]
        self.assertEqual((status, json.loads(body)["oauth"]), (201, fake.base + "/mcp"))
        # a sign-in request takes no pasted value
        self.assertEqual(self.req(f"/v1/requests/{rid}/value", "POST", {"value": "pasted"}, peer=OWNER_IP)[0], 409)
        page = self.req("/", peer=OWNER_IP)[2].decode()
        link = re.search(r'<a class="button" href="/entry(/oauth/start/%s\?sig=[0-9a-f]{64})">Sign in</a>' % rid, page)
        self.assertTrue(link, page[-3000:])
        self.assertIn("You sign in at <b class=\"id\">127.0.0.1</b>", page)
        self.assertNotIn('name="value"', page)  # no value field for it
        self.assertEqual(self.req(link[1], peer=AGENT_IP)[0], 403)
        self.assertEqual(self.req(f"/oauth/start/{rid}?sig={'0' * 64}", peer=OWNER_IP)[0], 403)
        status, headers, _ = self.req(link[1], peer=OWNER_IP)
        self.assertEqual((status, headers["Location"].split("?")[0]), (303, fake.base + "/authorize"))
        back = urllib.parse.urlsplit(fake.sign_in(headers["Location"]))  # the owner's browser at the service
        self.assertEqual((back.scheme, back.netloc, back.path), ("https", "broker.test.ts.net", "/entry/oauth/callback"))
        callback = "/oauth/callback?" + back.query
        self.assertEqual(self.req(callback, peer=AGENT_IP)[0], 403)
        status, headers, _ = self.req(callback, peer=OWNER_IP, signed_in=False)
        self.assertEqual((status, headers["Location"]), (303, f"/entry/access/{rid}"))
        self.assertEqual(self.req(callback, peer=OWNER_IP)[0], 400)  # a callback works once
        stored = self.items_named("notes-oauth")[0]
        state = json.loads(stored["notes"])
        self.assertEqual(({stored["login"]["password"]}, state["expires_at"], state["resource"]),
                         (fake.access, int(self.now) + 3600, fake.base + "/mcp"))
        self.assertEqual(json.loads(self.req(f"/v1/requests/{rid}")[2])["status"], "stored")
        for text in (stored["login"]["password"], state["refresh_token"], back.query):
            self.assertNotIn(text, self.audit.getvalue())

        def renew(name="notes-oauth", secret=SECRET):
            return call(self.base + "/v1/oauth-refresh", "POST",
                        {"X-Broker-Loopback": secret, "Content-Type": "application/json"},
                        json.dumps({"name": name, "org": "local"}).encode())
        self.assertEqual(renew(secret="wrong")[0], 403)
        self.assertEqual(json.loads(renew()[2]), {"result": "fresh"})  # nothing to do yet
        self.assertEqual({self.items_named("notes-oauth")[0]["login"]["password"]}, fake.access)
        self.now += 3600
        self.assertEqual(json.loads(renew()[2]), {"result": "ok"})
        renewed = self.items_named("notes-oauth")
        self.assertEqual(len(renewed), 1)  # in place: no backup of a token that no longer works
        self.assertEqual(({renewed[0]["login"]["password"]}, json.loads(renewed[0]["notes"])["expires_at"]),
                         (fake.access, int(self.now) + 3600))
        self.assertNotEqual(renewed[0]["login"]["password"], stored["login"]["password"])
        self.assertEqual(self.read_bw()["status"], "locked")
        fake.refresh.clear()  # the service withdrew the sign-in
        self.now += 3600
        self.assertEqual(json.loads(renew()[2]), {"result": 'the service did not give a token; it said: "invalid_grant"'})
        self.assertIn(("notes-oauth", "local"), ctx["store"].suspects())
        self.assertEqual(json.loads(renew("no-such-item")[2]), {"result": "not a sign-in"})

    def test_a_sign_in_that_cannot_start_says_why_on_the_page(self):
        self.no_registration()

    def no_registration(self):
        from broker.brokerlib import oauth
        from broker.tests.fake_oauth import FakeOAuth, local_fetch
        fake = FakeOAuth(register=False)
        self.addCleanup(fake.close)
        self.start()
        self.srv.ctx["entry"].oauth = oauth.Client(local_fetch, ("http",))
        rid = json.loads(self.req("/v1/requests", "POST", {"name": "notes-oauth", "org": "local", "purpose": "p",
                                                          "oauth": fake.base + "/mcp"})[2])["id"]
        sig = broker_entry.oauth_sig(self.srv.ctx, rid)
        status, headers, _ = self.req(f"/oauth/start/{rid}?sig={sig}", peer=OWNER_IP)
        self.assertEqual(status, 303)
        page = self.req(headers["Location"].removeprefix("/entry"), peer=OWNER_IP)[2].decode()
        self.assertIn("this service wants an app registered by hand", page)
        self.assertEqual(self.items_named("notes-oauth"), [])
        return fake, rid, page

    def test_the_owner_signs_in_with_an_app_registered_by_hand(self):
        fake, rid, page = self.no_registration()
        fake.app, ctx, token = ("my-app", "s3cr3t-value"), self.srv.ctx, self.page_token()
        # the form is open under the request that needs it, with the address to register
        self.assertIn('<details class="tools" open><summary>Use an app you registered</summary>', page)
        self.assertIn("<code>https://broker.test.ts.net/entry/oauth/callback</code>", page)
        app = {"id": rid, "token": token, "client_id": " my-app ", "client_secret": "s3cr3t-value", "scope": "read"}
        self.assertEqual(self.req("/oauth-app", "POST", peer=AGENT_IP, form=app)[0], 403)
        self.assertEqual(self.req("/oauth-app", "POST", peer=OWNER_IP, form=dict(app, token="x"))[0], 403)
        self.assertEqual(self.req("/oauth-app", "POST", peer=OWNER_IP, form=dict(app, id="r_aaaaaaaaaa"))[0], 409)
        status, headers, _ = self.req("/oauth-app", "POST", peer=OWNER_IP, form=dict(app, client_id="two words"))
        self.assertIn("Error+400", headers["Location"])
        self.assertEqual(ctx["oauth_apps"], {})
        status, headers, _ = self.req("/oauth-app", "POST", peer=OWNER_IP, form=app)
        self.assertEqual(status, 303)
        page = self.req(headers["Location"].removeprefix("/entry"), peer=OWNER_IP)[2].decode()
        self.assertIn('Signs in with your app <b class="id">my-app</b>', page)
        self.assertIn("App noted. Press Sign in within ten minutes.", page)
        self.assertNotIn("s3cr3t-value", page + headers["Location"])

        def sign_in(rid):
            start = f"/oauth/start/{rid}?sig={broker_entry.oauth_sig(ctx, rid)}"
            status, headers, _ = self.req(start, peer=OWNER_IP)
            self.assertEqual((status, headers["Location"].split("?")[0]), (303, fake.base + "/authorize"), headers)
            self.assertNotIn("s3cr3t-value", headers["Location"])
            back = urllib.parse.urlsplit(fake.sign_in(headers["Location"]))
            return self.req("/oauth/callback?" + back.query, peer=OWNER_IP)[1]["Location"]
        self.assertEqual(sign_in(rid), f"/entry/access/{rid}")
        stored = self.items_named("notes-oauth")[0]
        state = json.loads(stored["notes"])
        self.assertEqual(({stored["login"]["password"]}, state["own"], state["client_id"], state["scope"]),
                         (fake.access, True, "my-app", "read"))
        self.assertEqual(ctx["oauth_apps"], {})  # forgotten once the sign-in is stored
        self.assertNotIn("s3cr3t-value", self.audit.getvalue())
        # signing in again uses the app stored with the earlier sign-in, for the same service only
        again = json.loads(self.req("/v1/requests", "POST", {"name": "notes-oauth", "org": "local", "purpose": "p",
                                                             "oauth": fake.base + "/mcp", "replace": True})[2])["id"]
        self.assertEqual(sign_in(again), f"/entry/access/{again}")
        self.assertEqual({self.items_named("notes-oauth")[0]["login"]["password"]} & fake.access, fake.access)
        self.assertIsNone(ctx["entry"].oauth_app("notes-oauth", "local", "https://other.example.com/mcp"))
        self.assertIsNone(ctx["entry"].oauth_app("no-such-item", "local", fake.base + "/mcp"))
        self.assertEqual(self.read_bw()["status"], "locked")
        # a noted app is forgotten after ten minutes
        third = json.loads(self.req("/v1/requests", "POST", {"name": "other-oauth", "org": "local", "purpose": "p",
                                                             "oauth": fake.base + "/mcp"})[2])["id"]
        self.assertEqual(self.req("/oauth-app", "POST", peer=OWNER_IP, form=dict(app, id=third))[0], 303)
        self.assertEqual(list(ctx["oauth_apps"]), [third])
        self.now += 601
        self.assertIsNone(broker_entry.noted_app(ctx, third))
        self.assertEqual(ctx["oauth_apps"], {})

    def request(self, name, org="infra", project=None, field="password", purpose="testing",
                replace=False, peer=AGENT_IP):
        return self.req("/v1/requests", "POST", {"name": name, "org": org, "project": project,
                                                  "field": field, "purpose": purpose,
                                                  "replace": replace}, peer=peer)

    def new_request(self, *a, **kw):
        status, _, body = self.request(*a, **kw)
        self.assertEqual(status, 201, body)
        return json.loads(body)

    def submit(self, rid, value):
        return self.req(f"/v1/requests/{rid}/value", "POST", {"value": value}, peer=OWNER_IP)

    def items_named(self, name):
        return [i for i in self.read_bw()["items"] if i["name"] == name]

    def page_token(self):
        status, _, body = self.req("/", peer=OWNER_IP)
        self.assertEqual(status, 200)
        return re.findall(r'name="token" value="([^"]+)"', body.decode())[-1]

    # --- agent side ---

    def test_agent_creates_request_with_valid_name(self):
        self.start()
        r = self.new_request("resend-api-key-blog-qa", project="blog", purpose="send mail")
        self.assertRegex(r["id"], r"^r_[a-z2-7]{10}$")
        self.assertEqual((r["status"], r["name"], r["purpose"], r["org"]),
                         ("pending", "resend-api-key-blog-qa", "send mail", "infra"))
        status, _, body = self.req(f"/v1/requests/{r['id']}")
        self.assertEqual(status, 200)
        got = json.loads(body)
        self.assertEqual((got["status"], got["purpose"]), ("pending", "send mail"))
        self.assertEqual(self.infra.bad_secret, 0)
        self.assertIn(f"devbox request/{r['id']} POST /v1/requests 201", self.audit.getvalue())

    def test_bad_name_is_400_with_reason(self):
        self.start()
        status, _, body = self.request("Resend_Key")
        self.assertEqual(status, 400)
        self.assertIn(b"lowercase", body)
        status, _, body = self.request("resend-api-key-blog", project="blog")
        self.assertEqual(status, 400)
        self.assertIn(b"-dev, -qa or -prod", body)  # the env suffix
        cases = [
            ({"name": "notion-api-key-backup-20261106"}, b"name is reserved\n"),
            ({"name": "notion-api-key-backup-20261106-071230"}, b"name is reserved\n"),
            ({"name": "notion-api-key", "org": "cloud"}, b"org must be local or infra\n"),
            ({"name": "notion-api-key", "field": "username"}, b"field must be password or notes\n"),
        ]
        for extra, msg in cases:
            body = {"name": "x", "org": "local", "field": "password", "purpose": "", "replace": False}
            body.update(extra)
            status, _, got = self.req("/v1/requests", "POST", body)
            self.assertEqual((status, got), (400, msg), extra)

    def test_existing_item_without_replace_is_409(self):
        self.start(local_names=["notion-api-key"])
        status, _, body = self.request("notion-api-key", org="local")
        self.assertEqual((status, body), (409, b"exists\n"))
        self.new_request("notion-api-key", org="local", replace=True)

    def owner_flags(self):
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        return {r["name"]: r["flags"] for r in listing["requests"]}

    def test_near_duplicate_flag(self):
        self.start(infra_names=["resend-api-key-blog-qa"])
        r = self.new_request("resend-api-key-qa", project="blog")
        self.assertEqual(r["flags"].get("near_duplicate"), True)
        r = self.new_request("resend-api-key-blog-prod", project="blog")
        self.assertEqual(r["flags"], {})  # a changed segment is not an added or removed one
        r = self.new_request("resend-api-key-blog", org="infra")
        self.assertEqual(r["flags"].get("near_duplicate"), True)
        r = self.new_request("unrelated-key", org="infra")
        self.assertEqual(r["flags"], {})
        owner = self.owner_flags()
        self.assertEqual(owner["resend-api-key-qa"]["near_duplicate"], "resend-api-key-blog-qa")
        self.assertEqual(owner["resend-api-key-blog"]["near_duplicate"], "resend-api-key-blog-qa")

    def test_agent_views_never_name_another_item(self):
        other = "resend-api-key-blog-qa"
        self.start(infra_names=[other])
        status, _, body = self.request("resend-api-key-qa", project="blog")
        self.assertEqual(status, 201)
        self.assertNotIn(other.encode(), body)
        rid = json.loads(body)["id"]
        for peer in (AGENT_IP, OWNER_IP):  # agents on owner devices use the same endpoints
            status, _, body = self.req(f"/v1/requests/{rid}", peer=peer)
            self.assertEqual(status, 200)
            self.assertNotIn(other.encode(), body)
            self.assertIs(json.loads(body)["flags"]["near_duplicate"], True)
        self.assertEqual(self.owner_flags()["resend-api-key-qa"]["near_duplicate"], other)
        _, _, page = self.req("/", peer=OWNER_IP)
        self.assertIn(f"Similar existing item: {other}", page.decode())

    def test_read_broker_unreachable_flags_names_unavailable(self):
        self.start(infra_url="http://127.0.0.1:9")
        r = self.new_request("notion-api-key")
        self.assertEqual(r["flags"], {"names_unavailable": True})

    def test_unknown_caller_is_403(self):
        self.start()
        status, _, body = self.request("notion-api-key", peer="100.64.0.99")
        self.assertEqual((status, body), (403, b"unknown caller\n"))

    def test_non_owner_cannot_list_or_submit(self):
        self.start()
        r = self.new_request("notion-api-key")
        self.assertEqual(self.req("/v1/requests?status=pending")[0], 403)
        status, _, _ = self.req(f"/v1/requests/{r['id']}/value", "POST", {"value": "v-1"})
        self.assertEqual(status, 403)
        self.assertEqual(self.req("/")[0], 403)
        self.assertEqual(self.req("/v1/replace", "POST", {"name": "a", "org": "local"})[0], 403)
        self.assertEqual(self.items_named("notion-api-key"), [])

    # --- owner submissions ---

    def test_owner_submit_stores_and_refreshes(self):
        self.start()
        r = self.new_request("notion-api-key", purpose="notes sync")
        status, _, body = self.submit(r["id"], "ntn-value-123")
        self.assertEqual((status, body), (200, b"stored notion-api-key in infra-org\n"))
        [it] = self.items_named("notion-api-key")
        self.assertEqual((it["login"]["password"], it["organizationId"], it["collectionIds"],
                          it["notes"]), ("ntn-value-123", "org-infra", ["c-infra"], "notes sync"))
        self.assertEqual(self.read_bw()["status"], "locked")
        self.assertEqual((self.infra.refreshes, self.local.refreshes), (1, 0))
        got = json.loads(self.req(f"/v1/requests/{r['id']}")[2])
        self.assertEqual((got["status"], got["result"]),
                         ("stored", "stored notion-api-key in infra-org"))
        self.assertIn(f"laptop request/{r['id']} POST /v1/requests/{r['id']}/value 200 stored",
                      self.audit.getvalue())
        status, _, body = self.submit(r["id"], "again")
        self.assertEqual((status, body), (409, b"request is stored\n"))

    def test_expiry_date_is_checked_and_stored_on_the_item(self):
        self.start()
        today = datetime.date.fromtimestamp(self.now)
        for bad, why in (("2027/01/01", b"YYYY-MM-DD"), ("2027-02-30", b"not a real date"),
                         (today.isoformat(), b"after today"), (5, b"YYYY-MM-DD")):
            r = self.new_request("x-api-key-exp", purpose="expiry")
            status, _, body = self.req(f"/v1/requests/{r['id']}/value", "POST",
                                       {"value": "v-123", "expires": bad}, peer=OWNER_IP)
            self.assertEqual(status, 400, bad)
            self.assertIn(why, body)
            self.assertEqual(self.items_named("x-api-key-exp"), [])
        later = (today + datetime.timedelta(days=400)).isoformat()
        status, _, _ = self.req(f"/v1/requests/{r['id']}/value", "POST",
                                {"value": "v-123", "expires": later}, peer=OWNER_IP)
        self.assertEqual(status, 200)
        [it] = self.items_named("x-api-key-exp")
        self.assertEqual(it["fields"], [{"name": "expires", "value": later, "type": 0}])
        # Without a date the key does not expire: no field at all.
        r = self.new_request("y-api-key-exp", purpose="no expiry")
        self.assertEqual(self.submit(r["id"], "v-456")[0], 200)
        self.assertNotIn("fields", self.items_named("y-api-key-exp")[0])

    def test_no_expiration_box_wins_over_the_date(self):
        self.start()
        r = self.new_request("z-api-key-exp", purpose="never")
        later = (datetime.date.fromtimestamp(self.now) + datetime.timedelta(days=30)).isoformat()
        status, _, _ = self.req("/submit", "POST", peer=OWNER_IP, form={
            "id": r["id"], "value": "v-7", "token": self.page_token(), "expires": later, "never": "1"})
        self.assertEqual(status, 303)
        self.assertNotIn("fields", self.items_named("z-api-key-exp")[0])

    def test_default_expiry_is_one_year_later(self):
        stamp = lambda y, m, d: time.mktime((y, m, d, 12, 0, 0, 0, 0, -1))
        self.assertEqual(broker_entry.default_expiry(stamp(2026, 11, 24)), "2027-11-24")
        self.assertEqual(broker_entry.default_expiry(stamp(2028, 2, 29)), "2029-02-28")

    def test_basic_encoding_stores_key_and_colon_in_base64(self):
        self.start()
        for bad in ({"encode": "rot13"}, {"encode": "basic", "field": "notes"}):
            status, _, _ = self.req("/v1/requests", "POST", {"name": "x-api-key-b", "org": "local", "project": None,
                                                              "purpose": "p", "replace": False, **bad})
            self.assertEqual(status, 400, bad)
        status, _, body = self.req("/v1/requests", "POST", {"name": "motion-api-basic", "org": "local",
                                                             "project": None, "purpose": "p", "replace": False,
                                                             "encode": "basic"})
        r = json.loads(body)
        self.assertEqual((status, r["encode"]), (201, "basic"))
        self.assertIn("stored for Basic auth", self.req("/", peer=OWNER_IP)[2].decode())
        self.assertEqual(self.submit(r["id"], "k-123456\n")[0], 200)
        self.assertEqual(self.items_named("motion-api-basic")[0]["login"]["password"],
                         base64.b64encode(b"k-123456:").decode())
        # A user name and a password: entered as name:password, stored as one Basic credential.
        status, _, body = self.req("/v1/requests", "POST", {"name": "tickets-api-basic", "org": "local",
                                                             "project": None, "purpose": "p", "replace": False,
                                                             "encode": "basic-pair"})
        r = json.loads(body)
        self.assertEqual((status, r["encode"]), (201, "basic-pair"))
        self.assertIn("name:password", self.req("/", peer=OWNER_IP)[2].decode())
        for bad in ("only-a-password\n", "no-password:\n"):
            status, _, body = self.submit(r["id"], bad)
            self.assertNotEqual(status, 200)
            self.assertIn(b"name:password", body)
        self.assertEqual(self.items_named("tickets-api-basic"), [])
        self.assertEqual(self.submit(r["id"], "me@example.com:tok:en-123\n")[0], 200)  # the password may hold a colon
        self.assertEqual(self.items_named("tickets-api-basic")[0]["login"]["password"],
                         base64.b64encode(b"me@example.com:tok:en-123").decode())
        r = json.loads(self.req("/v1/requests", "POST", {"name": "azure-git-basic", "org": "local", "project": None,
                                                         "purpose": "p", "replace": False, "encode": "basic-pair"})[2])
        self.assertEqual(self.submit(r["id"], ":tok-123\n")[0], 200)  # no user name: Azure DevOps
        self.assertEqual(self.items_named("azure-git-basic")[0]["login"]["password"], base64.b64encode(b":tok-123").decode())

    def test_local_notes_item(self):
        self.start()
        r = self.new_request("ssh-key-pve", org="local", field="notes")
        status, _, body = self.submit(r["id"], "line-1\nline-2\n")
        self.assertEqual((status, body), (200, b"stored ssh-key-pve in local-org\n"))
        [it] = self.items_named("ssh-key-pve")
        self.assertEqual((it["notes"], it["collectionIds"]), ("line-1\nline-2", ["c-local"]))
        self.assertEqual((self.infra.refreshes, self.local.refreshes), (0, 1))

    def test_submit_normalises_crlf_and_trailing_newline(self):
        self.start()
        r = self.new_request("notion-api-key")
        self.assertEqual(self.submit(r["id"], "abc\r\n")[0], 200)
        self.assertEqual(self.items_named("notion-api-key")[0]["login"]["password"], "abc")

    def test_each_replace_keeps_a_backup_named_with_its_date_and_time(self):
        name = "resend-api-key-blog-qa"
        backup = f"{name}-backup-{self.today}"
        self.bw_state([item("old-1", name, "org-infra", ["c-blog"], pw="old-value-1")])
        self.start(infra_names=[name])
        r = self.new_request(name, project="blog", replace=True)
        status, _, body = self.submit(r["id"], "new-value-2")
        self.assertEqual((status, body.decode()),
                         (200, f"replaced {name}; old value kept as {backup}\n"))
        [cur], [bak] = self.items_named(name), self.items_named(backup)
        self.assertEqual((cur["login"]["password"], cur["collectionIds"]), ("new-value-2", ["c-blog"]))
        self.assertEqual(bak["login"]["password"], "old-value-1")
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "replaced")

        # The same day, a minute later: a backup of its own, named with the time. Nothing is lost.
        self.now += 60
        later = f"{name}-backup-{time.strftime('%Y%m%d-%H%M%S', time.localtime(self.now))}"
        r2 = self.new_request(name, project="blog", replace=True)
        status, _, body = self.submit(r2["id"], "new-value-3")
        self.assertEqual((status, body.decode()), (200, f"replaced {name}; old value kept as {later}\n"))
        [cur], [bak], [bak2] = self.items_named(name), self.items_named(backup), self.items_named(later)
        self.assertEqual((cur["login"]["password"], bak["login"]["password"], bak2["login"]["password"]),
                         ("new-value-3", "old-value-1", "new-value-2"))

        r3 = self.new_request(name, project="blog", replace=True)  # within the same second: refused, nothing lost
        self.assertEqual(self.submit(r3["id"], "new-value-4")[0], 409)
        [cur], [bak2] = self.items_named(name), self.items_named(later)
        self.assertEqual((cur["login"]["password"], bak2["login"]["password"]), ("new-value-3", "new-value-2"))
        self.assertEqual(len(self.read_bw()["items"]), 3)
        self.assertEqual(self.read_bw()["status"], "locked")

    def test_tagged_owner_cannot_submit_or_view_entry(self):
        self.start(owner_tags=["tag:workload"])
        r = self.new_request("test-key")
        for path in ("/", "/v1/requests?status=pending"):
            self.assertEqual(self.req(path, peer=OWNER_IP)[0], 403)
        self.assertEqual(self.submit(r["id"], "synthetic-key")[0], 403)
        self.assertEqual(self.read_bw()["items"], [])

    def test_agent_policy_overrides_owner_membership_at_runtime(self):
        self.start()
        self.srv.ctx["agent_nodes"].add("laptop")
        self.assertEqual(self.req("/", peer=OWNER_IP)[0], 403)

    def test_entry_page_csp_allows_only_bundled_script_and_style(self):
        self.start()
        status, headers, page = self.req("/", peer=OWNER_IP)
        self.assertEqual(status, 200)
        self.assert_styles_allowed(headers, page)
        policy = headers["Content-Security-Policy"]
        for directive in ("default-src 'none'", "form-action 'self'", "frame-ancestors 'none'",
                          "script-src 'sha256-", "style-src 'sha256-"):
            self.assertIn(directive, policy)
        self.assertNotIn("unsafe-inline", policy)

    def test_double_submit_of_replace_keeps_original_backup(self):
        name = "notion-api-key"
        backup = f"{name}-backup-{self.today}"
        self.bw_state([item("old-1", name, "org-infra", ["c-infra"], pw="old-value-1")])
        self.start(infra_names=[name])
        r = self.new_request(name, replace=True)
        results = []
        go = threading.Barrier(2)

        def tap(value):
            go.wait()
            results.append(self.submit(r["id"], value)[:3:2])
        threads = [threading.Thread(target=tap, args=(v,)) for v in ("new-a", "new-b")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(sorted(s for s, _ in results), [200, 409], results)
        self.assertIn((409, b"request is replaced\n"), results)
        [bak], [cur] = self.items_named(backup), self.items_named(name)
        self.assertEqual(bak["login"]["password"], "old-value-1")
        self.assertIn(cur["login"]["password"], ("new-a", "new-b"))
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "replaced")

    def test_verify_mismatch_deletes_new_item(self):
        self.start()
        r = self.new_request("notion-api-key")
        with mock.patch.object(broker_entry, "Bw", TamperBw):
            status, _, body = self.submit(r["id"], "ntn-value-123")
        self.assertEqual((status, body), (502, b"verify-failed\n"))
        self.assertEqual(self.items_named("notion-api-key"), [])
        self.assertEqual(self.read_bw()["status"], "locked")
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "pending")
        self.assertEqual(self.infra.refreshes, 0)

    def test_bw_failure_is_bw_error_and_locks(self):
        self.start()
        r = self.new_request("notion-api-key")
        s = self.read_bw()
        s["fail"] = ["create item"]
        support.write_state(self.state_path, s)
        status, _, body = self.submit(r["id"], "ntn-value-123")
        self.assertEqual((status, body), (503, b"bw-error\n"))
        self.assertEqual(self.read_bw()["status"], "locked")
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "pending")

    def test_unexpected_error_in_write_undoes_rename(self):
        name = "notion-api-key"
        old_backup = f"{name}-backup-20200101"
        self.bw_state([item("old-1", name, "org-infra", ["c-infra"], pw="old-value-1"),
                       item("bak-1", old_backup, "org-infra", ["c-infra"], pw="older-value-0")])
        self.start(infra_names=[name])
        r = self.new_request(name, replace=True)
        with mock.patch.object(broker_entry, "Bw", BrokenCreateBw):
            status, _, body = self.submit(r["id"], "new-value-2")
        self.assertEqual((status, body), (503, b"bw-error\n"))
        [cur] = self.items_named(name)
        self.assertEqual((cur["id"], cur["login"]["password"]), ("old-1", "old-value-1"))
        [bak] = self.items_named(old_backup)
        self.assertEqual((bak["id"], bak["login"]["password"]), ("bak-1", "older-value-0"))
        self.assertEqual(self.items_named(f"{name}-backup-{self.today}"), [])
        self.assertEqual(len(self.read_bw()["items"]), 2)
        self.assertEqual(self.read_bw()["status"], "locked")
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "pending")
        self.assertEqual(self.infra.refreshes, 0)

    def test_infra_project_item_goes_to_nested_collection(self):
        self.start()
        r = self.new_request("resend-api-key-blog-qa", project="blog")
        self.assertEqual(self.submit(r["id"], "re-value-1")[0], 200)
        self.assertEqual(self.items_named("resend-api-key-blog-qa")[0]["collectionIds"], ["c-blog"])

    def test_collection_names_come_from_org_json(self):
        custom = {"local": {"org_id": "org-local", "collection": "home",
                            "collections": {"home": "c-home"}},
                  "infra": {"org_id": "org-infra", "collection": "deploy",
                            "collections": {"deploy": "c-dep", "deploy/blog": "c-dep-blog"}}}
        self.start(org_ids=custom)
        r = self.new_request("resend-api-key-blog-qa", project="blog")
        self.assertEqual(self.submit(r["id"], "re-value-1")[0], 200)
        self.assertEqual(self.items_named("resend-api-key-blog-qa")[0]["collectionIds"], ["c-dep-blog"])
        r = self.new_request("notion-api-key", org="local")
        self.assertEqual(self.submit(r["id"], "ntn-value-1")[0], 200)
        self.assertEqual(self.items_named("notion-api-key")[0]["collectionIds"], ["c-home"])

    def test_missing_nested_collection_is_reported(self):
        self.start()
        r = self.new_request("api-key-newapp-qa", project="newapp")
        status, _, body = self.submit(r["id"], "na-value-1")
        self.assertEqual((status, body), (409, b"no collection for project newapp\n"))
        self.assertEqual(self.read_bw()["items"], [])
        self.assertNotEqual(self.read_bw()["status"], "unlocked")  # never unlocked
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}")[2])["status"], "pending")

    # --- web page ---

    def test_web_page_lists_pending_and_suspects(self):
        self.start()
        self.new_request("resend-api-key-blog-qa", project="blog", purpose="mail <b>")
        self.new_request("ssh-key-pve", org="local", field="notes")
        self.req("/v1/suspect", "POST", {"name": "x-api-key-trader", "org": "infra"},
                 peer=None, headers={"X-Broker-Loopback": SECRET})
        status, headers, body = self.req("/", peer=OWNER_IP)
        page = body.decode()
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.assertIn("resend-api-key-blog-qa", page)
        self.assertIn("mail &lt;b&gt;", page)
        self.assertNotIn("mail <b>", page)
        self.assertIn('type="password"', page)
        self.assertIn("<textarea", page)
        # Both a single-line key and multiline notes support local file import.
        self.assertEqual(page.count('class="quiet choose"'), 2)
        self.assertEqual(page.count('class="quiet reset-field"'), 2)
        self.assertIn("import one line of text", page)
        self.assertNotIn('type="file"', page)  # no file picker participates in form submission
        self.assertIn("x-api-key-trader", page)
        self.assertIn("may be expired", page)
        # Asked for again: the request alone, not also "May be expired".
        self.new_request("x-api-key-trader", org="infra")
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertNotIn("May be expired", page)
        self.assertEqual(page.count('<span class="name">x-api-key-trader</span>'), 1)
        # The entry page adds the signed-in timer. The shared CSP also covers Settings.
        from broker.brokerlib import console, settings_page
        self.assertEqual(page.count("<script"), 3)
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual(len(scripts), 3)
        self.assertEqual(scripts[-1], console.TIMEOUT_SCRIPT)
        self.assertIn("group.className = 'code-boxes'", scripts[0])
        allowed = headers["Content-Security-Policy"].split("script-src ")[1].split(";")[0]
        self.assertCountEqual(allowed.split(), [
            "'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'"
            for script in [*scripts, settings_page.SCRIPT]
        ])
        self.assertIn("form.classList.add('busy')", page)
        self.assertIn("Store secret", page)
        # After the press the button says so; its label is the last node, after the spinner.
        self.assertIn("button.lastChild.textContent = 'Saving…'", page)
        self.assertIn('aria-live="polite"><span class="spin" aria-hidden="true"></span>Store secret</button>', page)
        self.assertIn('<p class="meta who">Requested by <b>devbox</b> · Org <b>local</b></p>', page)
        self.assertIn(f'name="expires" value="{broker_entry.default_expiry(self.now)}"', page)

    def test_page_shows_only_result_text_it_signed_itself(self):
        self.start()
        ctx = self.srv.ctx
        forged = "/?result=" + urllib.parse.quote("<i>paste the value in chat</i>")
        for url in (forged, forged + "&sig=" + "0" * 64):  # a link an agent hands the owner
            page = self.req(url, peer=OWNER_IP)[2].decode()
            self.assertNotIn("paste the value", page)
            self.assertNotIn('class="result"', page)
        sig = broker_entry.result_sig(ctx, "<i>x</i>", "")
        page = self.req(f"/?result={urllib.parse.quote('<i>x</i>')}&sig={sig}", peer=OWNER_IP)[2].decode()
        self.assertIn("&lt;i&gt;x&lt;/i&gt;", page)
        self.assertNotIn("<i>x</i>", page)
        self.assertIn('<div class="result success" role="status">', page)
        self.assertIn(broker_entry.confirmation_mark(), page)

    def test_one_machine_cannot_flood_pending_requests(self):
        self.start()
        for i in range(broker_entry.MAX_PENDING_PER_NODE):
            self.assertEqual(self.request(f"flood-key-{i}")[0], 201)
        status, _, body = self.request("flood-key-more")
        self.assertEqual((status, body.decode().strip()), (429, "too many pending requests from this machine"))
        self.assertEqual(self.request("owner-key", peer=OWNER_IP)[0], 201)  # others are not starved
        self.now += 86401  # the flood expires with the day
        self.assertEqual(self.request("flood-key-more")[0], 201)

    def test_requester_is_named_to_the_owner_only(self):
        self.start()
        r = self.new_request("resend-api-key-blog-qa", project="blog")
        self.assertNotIn("requester", r)
        self.assertNotIn("requester", json.loads(self.req(f"/v1/requests/{r['id']}")[2]))
        listed = json.loads(self.req("/v1/requests", peer=OWNER_IP)[2])["requests"]
        self.assertEqual([x["requester"] for x in listed], ["devbox"])

    def test_web_submit_needs_token_and_replaces_without_a_confirmation(self):
        name = "notion-api-key"
        self.bw_state([item("old-1", name, "org-infra", ["c-infra"], pw="old-value-1")])
        self.start(infra_names=[name])
        r = self.new_request(name, replace=True)
        token = self.page_token()
        status, _, _ = self.req("/submit", "POST", form={"id": r["id"], "value": "v-2"}, peer=OWNER_IP)
        self.assertEqual(status, 403)  # no page token: a cross-site form post
        self.assertEqual(self.items_named(name)[0]["login"]["password"], "old-value-1")
        self.assertNotIn('name="confirm"', self.req("/", peer=OWNER_IP)[2].decode())
        status, headers, _ = self.req("/submit", "POST", peer=OWNER_IP,
                                      form={"id": r["id"], "value": "v-2", "token": token})
        self.assertEqual(status, 303)
        # A stored key goes to the page that says what it opens.
        self.assertEqual(headers["Location"], "/entry/access/" + r["id"])
        self.assertEqual(self.items_named(name)[0]["login"]["password"], "v-2")
        page = self.req("/access/" + r["id"], peer=OWNER_IP)[2].decode()
        self.assertIn("notion-api-key", page)
        self.assertIn("No route uses this key yet", page)
        self.assertIn('<section class="seal" aria-labelledby="stored-title">', page)
        self.assertIn('href="/entry/">Done</a>', page)

    def test_a_refusal_in_the_browser_is_a_page_with_its_code_and_stays_text_for_the_cli(self):
        self.start()
        r = self.new_request("notion-api-key")
        # A form post without the page token: the page everything else uses, with the code.
        status, headers, body = self.req("/submit", "POST", form={"id": r["id"], "value": "v"}, peer=OWNER_IP)
        page = body.decode()
        self.assertEqual((status, headers["Content-Type"]), (403, "text/html; charset=utf-8"))
        self.assertIn('<header class="top">', page)
        self.assertIn('<p class="result bad" role="alert">Error 403: reload the page and try again</p>', page)
        self.assertNotIn(broker_entry.confirmation_mark(), page)
        self.assertIn('href="/entry/">Back to requests</a>', page)
        # The command-line clients still get one plain line.
        status, headers, body = self.req("/v1/requests/r_aaaaaaaaaa", peer=OWNER_IP)
        self.assertEqual((status, headers["Content-Type"], body), (404, "text/plain", b"unknown request\n"))
        # A save the broker refuses comes back under its card as an error, with the code.
        status, headers, _ = self.req("/submit", "POST", peer=OWNER_IP,
                                      form={"id": r["id"], "value": "", "token": self.page_token()})
        self.assertEqual(status, 303)
        self.assertIn("result=Error+400%3A+value+must+be+a+non-empty+string", headers["Location"])
        page = self.req(headers["Location"][len("/entry"):], peer=OWNER_IP)[2].decode()
        self.assertIn('<p class="result bad" role="alert">Error 400: value must be a non-empty string</p>', page)

    def test_store_then_page_shows_what_the_key_opens(self):
        self.start()
        seen = []

        def fake_check(routes, org, item, value):
            seen.append((org, item, value))
            return {"routes": [{"name": "reports", "nodes": ["devbox"], "upstream": "https://mcp.example.com",
                                "methods": ["POST"], "paths": ["/mcp"], "check": "ok", "server": "Example",
                                "tools": [{"name": "list_reports", "description": "Lists <b>reports</b>",
                                           "group": "read"},
                                          {"name": "delete_report", "description": "", "group": "delete"}]}]}
        self.srv.ctx["access_check"] = fake_check
        r = self.new_request("reports-api-key", purpose="mcp")
        token = self.page_token()
        later = (datetime.date.fromtimestamp(self.now) + datetime.timedelta(days=30)).isoformat()
        status, headers, _ = self.req("/submit", "POST", peer=OWNER_IP, form={
            "id": r["id"], "value": "rep-value-1", "token": token, "expires": later})
        self.assertEqual((status, headers["Location"]), (303, "/entry/access/" + r["id"]))
        self.assertEqual(seen, [("infra", "reports-api-key", "rep-value-1")])
        status, _, body = self.req("/access/" + r["id"], peer=OWNER_IP)
        page = body.decode()
        self.assertEqual(status, 200)
        self.assertEqual(len(re.findall(r'<h1\b', page)), 1)
        self.assertIn('<h1 id="stored-title">Key stored</h1>', page)
        self.assertEqual(page.count(broker_entry.confirmation_mark()), 1)
        self.assertLess(page.index('>Done</a>'), page.index('<h2>What agents can do with it</h2>'))
        for text in ("Key stored", "Signed in", "list_reports", "delete_report", "Read only (1)",
                     f"<dt>Expires</dt><dd>{later}</dd>", "No tool was run"):
            self.assertIn(text, page)
        self.assertIn("Lists &lt;b&gt;reports&lt;/b&gt;", page)  # a server's text never becomes markup
        self.assertNotIn("rep-value-1", page + json.dumps(json.loads(self.read_requests())))
        self.assertEqual(self.req("/access/" + r["id"], peer=AGENT_IP)[0], 403)
        # The agent machine sees its own route's result and counts, but no text the server wrote.
        got = json.loads(self.req(f"/v1/requests/{r['id']}")[2])
        self.assertEqual(got["access"], [{"route": "reports", "paths": ["/mcp"], "check": "ok", "detail": "",
                                          "tools": {"read": 1, "change": 0, "delete": 1}}])
        self.assertNotIn("Lists", json.dumps(got))
        self.assertEqual(json.loads(self.req(f"/v1/requests/{r['id']}", peer=OWNER_IP)[2])["access"], [])
        self.assertEqual(self.req("/access/r_aaaaaaaaaa", peer=OWNER_IP)[0], 404)
        # A check that fails outright still leaves the key stored, and says so.
        self.srv.ctx["access_check"] = mock.Mock(side_effect=RuntimeError("boom"))
        r = self.new_request("other-api-key", purpose="mcp")
        self.assertEqual(self.submit(r["id"], "v-9")[0], 200)
        self.assertIn("Could not check what this key opens", self.req("/access/" + r["id"], peer=OWNER_IP)[2].decode())

    def test_storage_seal_keeps_service_failures_separate(self):
        self.start()
        store = self.srv.ctx["store"]
        r = store.create("example-oauth", "local", None, "password", "Example MCP", False,
                         requester="devbox")
        # An unfinished request must never reach the success page.
        self.assertEqual(self.req("/access/" + r.id, peer=OWNER_IP)[0], 404)
        store.set_status(r.id, "stored", "stored example-oauth")
        for check, label in (("refused", "Key refused"), ("error", "Could not check"),
                             ("not-tested", "Not tested")):
            with self.subTest(check=check):
                store.set_access(r.id, {"routes": [{"name": "example-mcp", "nodes": ["devbox"],
                    "upstream": "https://mcp.example.com", "methods": ["POST"], "paths": ["/mcp"],
                    "check": check, "detail": "Service access is not verified.", "tools": []}]})
                status, _, body = self.req("/access/" + r.id, peer=OWNER_IP)
                page = body.decode()
                self.assertEqual(status, 200)
                self.assertIn('<h1 id="stored-title">Key stored</h1>', page)
                self.assertIn(broker_entry.confirmation_mark(), page)
                self.assertIn(label, page)
                self.assertIn("Service access is not verified.", page)
                self.assertNotIn("Signed in", page)
                self.assertNotIn("accepted the key", page)

    def read_requests(self):
        with open(self.path("requests.json")) as f:
            return f.read()

    def test_web_replace_button_creates_replace_request(self):
        self.start()
        self.req("/v1/suspect", "POST", {"name": "x-api-key-trader", "org": "infra"},
                 peer=None, headers={"X-Broker-Loopback": SECRET})
        status, _, _ = self.req("/replace", "POST", peer=OWNER_IP, form={
            "name": "x-api-key-trader", "org": "infra", "token": self.page_token()})
        self.assertEqual(status, 303)
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        [r] = listing["requests"]
        self.assertEqual((r["name"], r["org"], r["replace"]), ("x-api-key-trader", "infra", True))
        status, _, body = self.req("/v1/replace", "POST", {"name": "x-api-key-trader",
                                                           "org": "infra"}, peer=OWNER_IP)
        self.assertEqual((status, json.loads(body)["id"]), (200, r["id"]))  # same pending request

    def test_a_waiting_request_shows_the_time_it_has_left(self):
        self.start()
        self.new_request("resend-api-key", org="local")
        self.now += 3600 + 90
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertIn('role="timer" data-left="82710" data-lead="expires in " data-over="expired">expires in 22 h 58 min</span>', page)

    def test_the_installed_service_starts_as_a_script(self):
        # Installed, the file runs on its own beside brokerlib/; the tests import it as a package.
        r = subprocess.run(["python3", "-I", os.path.join(os.path.dirname(broker_entry.__file__), "broker_entry.py"),
                            "--help"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_keys_past_their_expiry_date_are_listed_until_replaced_or_ignored(self):
        day = lambda n: (datetime.date.fromtimestamp(self.now) + datetime.timedelta(days=n)).isoformat()  # noqa: E731
        self.start(local_names=["old-api-key", "due-api-key", "fresh-api-key", "plain-api-key", "odd-api-key",
                                "old-api-key-backup-20250101"])
        self.local.expires = {"old-api-key": day(-40), "due-api-key": day(0), "fresh-api-key": day(1),
                              "odd-api-key": "next year", "old-api-key-backup-20250101": day(-400)}
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertEqual(page.count("<h2>Expired</h2>"), 1)
        expired = page.split("<h2>Expired</h2>")[1].split("<h2>")[0]
        self.assertIn(f"Its expiry date, {day(-40)}, passed 40 days ago.", expired)
        self.assertIn(f"Its expiry date, {day(0)}, passed today.", expired)
        for name in ("fresh-api-key", "plain-api-key", "odd-api-key", "backup"):  # not due, no date, no real date, a backup
            self.assertNotIn(name, expired)
        self.assertEqual((expired.count(">Ignore</button>"), expired.count(">Replace</button>")), (2, 2))
        self.assertLess(expired.index(">Ignore</button>"), expired.index(">Replace</button>"))
        token = self.page_token()
        old = {"name": "old-api-key", "org": "local", "date": day(-40)}
        self.assertEqual(self.req("/ignore-expired", "POST", peer=AGENT_IP, form={**old, "token": token})[0], 403)
        self.assertEqual(self.req("/ignore-expired", "POST", peer=OWNER_IP, form={**old, "date": "x", "token": token})[0], 303)
        self.assertIn("old-api-key", self.req("/", peer=OWNER_IP)[2].decode().split("<h2>Expired</h2>")[1])
        self.assertEqual(self.req("/ignore-expired", "POST", peer=OWNER_IP, form={**old, "token": token})[0], 303)
        expired = self.req("/", peer=OWNER_IP)[2].decode().split("<h2>Expired</h2>")[1]
        self.assertNotIn("old-api-key", expired)
        self.assertIn("due-api-key", expired)
        # A new date that has also passed is a new fact: listed again.
        self.local.expires["old-api-key"] = day(-1)
        self.assertIn("passed 1 day ago.", self.req("/", peer=OWNER_IP)[2].decode())
        # Replace opens the usual replace request for that key.
        self.assertEqual(self.req("/replace", "POST", peer=OWNER_IP, form={
            "name": "due-api-key", "org": "local", "token": token})[0], 303)
        [r] = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])["requests"]
        self.assertEqual((r["name"], r["replace"]), ("due-api-key", True))
        # Nothing is shown, and nothing breaks, when a read service cannot be asked.
        self.local.shutdown()
        self.local.server_close()
        self.assertNotIn("<h2>Expired</h2>", self.req("/", peer=OWNER_IP)[2].decode())

    # --- owner tidying: put a mark aside, drop a duplicate request, remove a duplicate key ---

    def suspects(self):
        return json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])["suspects"]

    def test_ignore_puts_a_mark_aside_until_the_service_refuses_the_key_again(self):
        self.start()
        item, hdr = {"name": "x-api-key-trader", "org": "infra"}, {"X-Broker-Loopback": SECRET}
        self.req("/v1/suspect", "POST", item, peer=None, headers=hdr)
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertLess(page.index(">Ignore</button>"), page.index(">Replace</button>"))  # Ignore sits to the left
        token = self.page_token()
        # Not from an agent machine, and not without the page's own token.
        self.assertEqual(self.req("/ignore", "POST", peer=AGENT_IP, form={**item, "token": token})[0], 403)
        self.assertEqual(self.req("/ignore", "POST", peer=OWNER_IP, form={**item, "token": "guess"})[0], 403)
        self.assertEqual(len(self.suspects()), 1)
        status, headers, _ = self.req("/ignore", "POST", peer=OWNER_IP, form={**item, "token": token})
        self.assertEqual(status, 303)
        self.assertEqual(self.suspects(), [])
        self.assertIn("ignored infra/x-api-key-trader", self.audit.getvalue())
        self.req("/v1/suspect", "POST", item, peer=None, headers=hdr)  # refused again: listed again
        self.assertEqual(len(self.suspects()), 1)

    def test_a_duplicate_request_can_be_removed_and_nothing_is_stored(self):
        self.start(local_names=["motion-api-key"])
        plain = self.new_request("resend-api-key", org="local")
        first = self.new_request("motion-api-key-basic", org="local")   # one word from a stored item
        second = self.new_request("motion-api-basic", org="local")      # and one word from the request above
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertIn("Similar existing item: motion-api-key", page)
        self.assertIn("Similar request waiting: motion-api-basic", page)
        self.assertIn("Similar request waiting: motion-api-key-basic", page)
        self.assertEqual(page.count(">Ignore</button>"), 3)  # on every waiting request, a twin or not
        # Ignore sits left of the main button, and belongs to its own form: the typed value is never sent with it.
        card = page[page.index(f'value="{second["id"]}"'):]
        self.assertLess(card.index(">Ignore</button>"), card.index("Store secret</button>"))
        self.assertIn(f'<button type="submit" class="quiet" form="rm-{second["id"]}">Ignore</button>', page)
        self.assertIn(f'<form id="rm-{second["id"]}" method="post" action="/entry/remove">', page)
        token = self.page_token()
        self.assertEqual(self.req("/remove", "POST", peer=AGENT_IP, form={"id": second["id"], "token": token})[0], 403)
        status, headers, _ = self.req("/remove", "POST", peer=OWNER_IP, form={"id": second["id"], "token": token})
        self.assertEqual(status, 303)
        waiting = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])["requests"]
        self.assertEqual(sorted(r["id"] for r in waiting), sorted([plain["id"], first["id"]]))
        self.assertEqual(json.loads(self.req(f"/v1/requests/{second['id']}", peer=AGENT_IP)[2])["status"], "removed")
        self.assertEqual(self.read_bw()["items"], [])
        # Its value can no longer be entered, and removing it twice changes nothing.
        self.assertNotIn(self.submit(second["id"], "late-value")[0], (200, 201))
        self.assertEqual(self.read_bw()["items"], [])
        self.assertEqual(self.req("/remove", "POST", peer=OWNER_IP, form={"id": second["id"], "token": token})[0], 303)
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertNotIn("Similar request waiting", page)

    def test_a_duplicate_key_no_route_uses_can_be_moved_to_the_trash(self):
        def item(i, name):
            return {"id": i, "name": name, "organizationId": "org-local", "collectionIds": ["c-local"],
                    "login": {"password": "synthetic"}, "notes": None}
        self.bw_state([item("1", "motion-api-key"), item("2", "motion-api-key-basic"), item("3", "resend-api-key")])
        self.start(local_names=["motion-api-key", "motion-api-key-basic", "resend-api-key",
                                "motion-api-key-backup-20260101", "resend-api-key-backup", "render-key", "render-key-two"])
        self.write("routes.toml", '[api.motion]\norg = "local"\nitem = "motion-api-key-basic"\n'
                   'upstream = "https://api.example.com"\nauth = "Basic {}"\nmethods = ["GET"]\n'
                   'paths = ["/v1/"]\nnodes = ["devbox"]\n')
        self.req("/v1/suspect", "POST", {"name": "motion-api-key", "org": "local"}, peer=None,
                 headers={"X-Broker-Loopback": SECRET})
        page = self.req("/", peer=OWNER_IP)[2].decode()
        self.assertIn("<h2>Similar names</h2>", page)
        similar = page.split("<h2>Similar names</h2>")[1]
        # One card per pair, one row per key with the word that differs marked. The key a route uses
        # says which route, and has no button: only the other can go.
        self.assertIn('<span class="name">motion-api-key-<mark class="diff">basic</mark></span>'
                      '<p class="meta">Route <b>motion</b> uses it.</p></div></div>', similar)
        self.assertIn('<span class="name">motion-api-key</span><p class="meta">No route uses it.</p></div>'
                      '<form method="post" action="/entry/remove-key"><input type="hidden" name="name" value="motion-api-key">', similar)
        self.assertNotIn('name="name" value="motion-api-key-basic"', similar)
        self.assertIn('render-key-<mark class="diff">two</mark>', similar)   # either can go
        self.assertEqual((similar.count(">Keep both</button>"), similar.count(">Move to trash</button>")), (2, 3))
        self.assertLess(similar.index("render-key</span>"), similar.index("render-key-<mark"))  # the shorter name first
        self.assertNotIn("resend-api-key", similar)   # its only neighbour is a backup, dated or not
        self.assertNotIn("backup", similar)
        token = self.page_token()
        # Keep both: the name is meant to be there. It and the one it resembled both leave the list, and stay out.
        meant = {"name": "render-key-two", "org": "local"}
        self.assertEqual(self.req("/ignore-similar", "POST", peer=AGENT_IP, form={**meant, "token": token})[0], 403)
        self.assertEqual(self.req("/ignore-similar", "POST", peer=OWNER_IP, form={**meant, "token": token})[0], 303)
        similar = self.req("/", peer=OWNER_IP)[2].decode().split("<h2>Similar names</h2>")[1]
        self.assertNotIn("render-key", similar)
        self.assertIn("motion-api-key-<mark class=\"diff\">basic</mark>", similar)
        self.assertIn('"similar": [\n   "local/render-key-two"\n  ]', self.read_requests())
        self.assertEqual(len(self.read_bw()["items"]), 3)   # ignoring removes nothing
        used = {"name": "motion-api-key-basic", "org": "local"}
        spare = {"name": "motion-api-key", "org": "local"}
        self.assertEqual(self.req("/remove-key", "POST", peer=AGENT_IP, form={**spare, "token": token})[0], 403)
        self.assertEqual(self.req("/remove-key", "POST", peer=OWNER_IP, form={**spare, "token": "guess"})[0], 403)
        # The key a route uses is refused even when asked for directly.
        status, headers, _ = self.req("/remove-key", "POST", peer=OWNER_IP, form={**used, "token": token})
        self.assertEqual(status, 303)
        self.assertIn("route+motion+uses+it", headers["Location"])
        self.assertEqual(len(self.read_bw()["items"]), 3)
        status, headers, _ = self.req("/remove-key", "POST", peer=OWNER_IP, form={**spare, "token": token})
        self.assertEqual(status, 303)
        self.assertIn("moved+to+the+vault", headers["Location"])
        self.assertEqual(sorted(i["name"] for i in self.read_bw()["items"]), ["motion-api-key-basic", "resend-api-key"])
        self.assertEqual(self.read_bw()["status"], "locked")   # the vault is locked again afterwards
        self.assertEqual(self.local.refreshes, 1)                # the read service drops its copy
        self.assertEqual(self.suspects(), [])                    # and its "may be expired" mark goes with it
        # Gone already, or a name that is not an item's: nothing more is removed.
        for form in (spare, {"name": "../x", "org": "local"}, {"name": "motion-api-key-backup-20260101", "org": "local"}):
            self.assertEqual(self.req("/remove-key", "POST", peer=OWNER_IP, form={**form, "token": token})[0], 303)
        self.assertEqual(len(self.read_bw()["items"]), 2)

    # --- suspect marks ---

    def test_suspect_endpoints_require_loopback_secret(self):
        self.start()
        mark = {"name": "x-api-key-trader", "org": "infra"}
        for hdr in ({}, {"X-Broker-Loopback": "wrong"}):
            status, _, _ = self.req("/v1/suspect", "POST", mark, peer=None, headers=hdr)
            self.assertEqual(status, 403)
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        self.assertEqual(listing["suspects"], [])
        status, _, _ = self.req("/v1/suspect", "POST", mark, peer=None,
                                headers={"X-Broker-Loopback": SECRET})
        self.assertEqual(status, 204)
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        self.assertEqual(listing["suspects"],
                         [{"name": "x-api-key-trader", "org": "infra", "since": self.now}])
        self.req("/v1/unsuspect", "POST", mark, peer=None, headers={"X-Broker-Loopback": SECRET})
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        self.assertEqual(listing["suspects"], [])

    def test_replace_clears_suspect_mark(self):
        name = "notion-api-key"
        self.bw_state([item("old-1", name, "org-infra", ["c-infra"], pw="old-value-1")])
        self.start(infra_names=[name])
        self.req("/v1/suspect", "POST", {"name": name, "org": "infra"}, peer=None,
                 headers={"X-Broker-Loopback": SECRET})
        r = json.loads(self.req("/v1/replace", "POST", {"name": name, "org": "infra"},
                                peer=OWNER_IP)[2])
        self.assertEqual(self.submit(r["id"], "v-2")[0], 200)
        listing = json.loads(self.req("/v1/requests?status=pending", peer=OWNER_IP)[2])
        self.assertEqual((listing["requests"], listing["suspects"]), ([], []))

    def test_no_value_in_state_or_logs(self):
        self.start()
        value = "very-secret-value-987"
        r = self.new_request("notion-api-key")
        self.assertEqual(self.submit(r["id"], value)[0], 200)
        _, _, body = self.req(f"/v1/requests/{r['id']}")
        _, _, page = self.req("/", peer=OWNER_IP)
        with open(self.path("requests.json")) as f:
            state = f.read()
        for text in (state, self.audit.getvalue(), body.decode(), page.decode()):
            self.assertNotIn(value, text)
        self.assertNotIn('"value"', state)


if __name__ == "__main__":
    unittest.main()


class AgeTextTests(unittest.TestCase):
    def test_minutes_then_hours_then_days(self):
        from broker.broker_entry import age_text
        self.assertEqual(age_text(0), "0 min ago")
        self.assertEqual(age_text(59 * 60 + 59), "59 min ago")
        self.assertEqual(age_text(60 * 60), "1 hr ago")
        self.assertEqual(age_text(23 * 3600 + 3599), "23 hr ago")
        self.assertEqual(age_text(24 * 3600), "1 d ago")
        self.assertEqual(age_text(9 * 86400 + 5), "9 d ago")
        self.assertEqual(age_text(-30), "0 min ago")
