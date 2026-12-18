"""Owner decisions, untrusted status reports and native launch with synthetic fixtures."""
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch, Mock

from broker import approval_worker
from broker.brokerlib import native_sessions as sessions
from broker.brokerlib.approvals import Refused, totp
from broker.tests import test_approvals


class Decisions(unittest.TestCase):
    setUp = test_approvals.ApprovalTests.setUp
    open_store = test_approvals.ApprovalTests.open_store
    enroll = test_approvals.ApprovalTests.enroll

    def report(self, method="claude.ai", expiry=0, device="nTestCNTRL"):
        return sessions.handle(self.store,"devbox",dict(op="native-report",
            report=dict(method=method,expiry=expiry)),device)

    def owner(self, **changes):
        return sessions.handle(self.store,"laptop",dict(op="native-sessions",**changes))

    def approve(self, seed, revision="1", action="allow"):
        self.now += 31
        return self.owner(action=action,node="devbox",revision=revision,code=totp(seed,self.now//30))

    def test_signed_in_owner_can_allow_and_revoke_without_another_code(self):
        seed = self.enroll()
        self.now += 31
        self.report()
        identity = Mock()
        identity.device.return_value = ("laptop", False, "nOwnerCNTRL")
        def call(op, **fields):
            return approval_worker.dispatch(self.store, identity, dict(op=op, peer="127.0.0.1", **fields), False)
        token = test_approvals.console_login(self.store, call, totp(seed, self.now//30))
        data = call("native-sessions", session=token, action="allow", node="devbox", revision="1")
        self.assertNotIn('name="code"', sessions.render(data, "csrf", "/sessions"))
        self.assertTrue(self.report()["allowed"])
        call("native-sessions", session=token, action="revoke", node="devbox", revision="2")
        self.assertFalse(self.report()["allowed"])

    def test_default_deny_approval_expiry_and_replay(self):
        seed = self.enroll()
        self.assertFalse(self.report()["allowed"])
        with self.assertRaises(Refused):
            self.owner(action="allow",node="devbox",revision="1",code="bad")
        self.approve(seed)
        self.assertTrue(self.report()["allowed"])
        with self.assertRaises(Refused):
            self.approve(seed)
        self.now += 3600
        self.assertFalse(self.report()["allowed"])

    def test_device_change_and_revoke(self):
        seed = self.enroll()
        self.report()
        self.approve(seed)
        self.approve(seed,"2","revoke")
        self.assertFalse(self.report()["allowed"])
        self.approve(seed,"3")
        self.assertFalse(self.report(device="nOtherCNTRL")["allowed"])
        self.assertFalse(self.report()["allowed"])

    def test_next_step_distinguishes_machine_report_from_launch_permission(self):
        seed = self.enroll()
        def page():
            return sessions.render(self.owner(), "csrf", "/sessions")
        self.assertIn("No report yet", page())
        self.assertIn("claude-remote --status", page())
        self.report("oauth_token")
        self.assertIn("requires a native Claude Code login", page())
        self.assertNotIn('value="allow"', page())
        self.report()
        self.assertIn("Launch blocked", page())
        self.assertIn("Approve new launches", page())
        self.approve(seed, "2")
        self.assertIn("Launch allowed until", page())
        self.assertIn("to start Remote Control", page())

    def test_status_expiry_stale_and_signout(self):
        seed = self.enroll()
        self.report(expiry=self.now+100)
        self.assertIn("within 24 hours", sessions.render(self.owner(),"csrf","/sessions"))
        self.approve(seed)
        self.assertEqual(self.report()["until"],self.now+69)
        self.assertFalse(self.report("none")["allowed"])
        self.assertFalse(self.report()["allowed"])
        self.now += sessions.FRESH
        with self.assertRaises(Refused):
            self.approve(seed,"4")
        page = sessions.render(self.owner(),"csrf","/sessions")
        self.assertIn("report expired after 15 minutes", page)
        self.assertIn("claude-remote --status", page)
        self.assertNotIn('value="allow"', page)

    def test_reject_external_data_and_tagged_approver(self):
        bad = dict(op="native-report",report=dict(method="claude.ai",expiry=0,email="private-marker"))
        for who in ("laptop","devbox"):
            with self.assertRaises(Refused):
                sessions.handle(self.store,who,bad,"nTestCNTRL")
        identity = Mock()
        identity.device.return_value = ("laptop",True,"nTestCNTRL")
        with self.assertRaises(Refused):
            approval_worker.dispatch(self.store,identity,dict(op="native-sessions",peer="127.0.0.1"),False)
        self.assertNotIn("private-marker","".join(self.store.db.iterdump()))


class Launcher(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(Path(__file__).resolve().parents[2]/"client/broker"))
        self.launch = self.module["remote"]
        self.call = Mock(return_value=(200,'{"allowed":true,"now":10,"until":100}'))
        self.enterContext(patch.dict(self.launch.__globals__,role=lambda:"agent",
            _broker_url=lambda:"https://broker.test",call=self.call))
        self.run = self.enterContext(patch.object(subprocess,"run"))
        self.execute = self.enterContext(patch.object(os,"execve",side_effect=SystemExit(0)))
        self.out = self.enterContext(patch.object(sys,"stdout",io.StringIO()))
        self.args = ["--binary",sys.executable]

    def status(self, method, **fields):
        data = dict(authMethod=method,loggedIn=True,email="private-marker",**fields)
        self.run.return_value = subprocess.CompletedProcess([],0,json.dumps(data).encode())

    def test_native_only_and_sanitized(self):
        self.status("claude.ai",loginExpiresAt="2030-01-01T00:00:00Z")
        with patch.dict(os.environ,CLAUDE_CODE_OAUTH_TOKEN="fake",ANTHROPIC_BASE_URL="fake"), self.assertRaises(SystemExit):
            self.launch(self.args)
        self.assertEqual(self.call.call_args.args[2],dict(method="claude.ai",expiry=1893456000))
        _, argv, env = self.execute.call_args.args
        self.assertEqual(argv[1:],["remote-control"])
        self.assertEqual(self.run.call_args.kwargs["env"],env)
        self.assertFalse({"CLAUDE_CODE_OAUTH_TOKEN","ANTHROPIC_BASE_URL"} & env.keys())
        self.assertNotIn("private-marker",self.out.getvalue())

    def test_denied_expired_unknown_and_wrong_method(self):
        for method in ("oauth_token","api_key","third_party","malformed","none","claude.ai"):
            self.status(method,loginExpiresAt=2)
            with self.assertRaises(SystemExit):
                self.launch(self.args)
        self.status("claude.ai")
        self.call.return_value = (403,"")
        with self.assertRaises(SystemExit):
            self.launch(self.args)
        self.execute.assert_not_called()

    def test_status_does_not_launch_or_run_shim(self):
        self.status("claude.ai")
        self.launch(self.args+["--status"])
        self.assertIn("Expiry unknown",self.out.getvalue())
        with self.assertRaises(SystemExit):
            self.launch(["--binary",str(Path(__file__).resolve().parents[2]/"client/broker")])
        self.run.assert_called_once()
        self.execute.assert_not_called()

    def test_watch_warns_on_expiration_without_launching(self):
        self.status("claude.ai",loginExpiresAt=1000)
        err = io.StringIO()
        with patch.object(sys,"stderr",err), patch("time.sleep",side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.launch(self.args+["--watch"])
        self.assertIn("within 24 hours",err.getvalue())
        self.execute.assert_not_called()
