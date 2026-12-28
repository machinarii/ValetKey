"""Offline machine-access workflow with synthetic nodes, session, and public artifacts."""
import base64
import hashlib
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch

from broker import approval_worker
from broker.brokerlib import inbox, jobs
from broker.brokerlib.approvals import Refused, totp
from broker.tests import test_approvals


class MachineJobs(unittest.TestCase):
    setUpStore = test_approvals.ApprovalTests.setUp
    open_store = test_approvals.ApprovalTests.open_store
    enroll = test_approvals.ApprovalTests.enroll

    def setUp(self):
        self.setUpStore()
        self.routes.write_text('[security]\nagent_nodes=["builder","worker","staging"]\n')
        self.pins = {"builder":"nOneCNTRL","worker":"nTwoCNTRL","staging":"nThreeCNTRL"}
        self.enterContext(patch.object(jobs,"PINS",self.routes.parent/"agent-pins.json"))
        jobs.PINS.write_text(json.dumps(self.pins))
        seed = self.enroll()
        self.now += 31
        self.token = test_approvals.console_login(self.store,
            lambda op, **fields: self.rpc("laptop", op, **fields), totp(seed, self.now//30))
        self.client = runpy.run_path("client/broker")

    def rpc(self, who, op, **msg):
        identity = Mock()
        identity.device.return_value = (who,False,self.pins.get(who,"nOwnerCNTRL"))
        return approval_worker.dispatch(self.store,identity,dict(peer="127.0.0.1",op=op,**msg),False)

    def agent(self, action, who="builder", **fields):
        return self.rpc(who,"agent-jobs",body=dict(action=action,**fields))

    def owner(self, action, **fields):
        return self.rpc("laptop","owner-jobs",session=self.token,body=dict(action=action,**fields))

    def request(self, kind="health", **fields):
        return self.agent("request",kind=kind,target="worker",**fields)["id"]

    def claim(self, operation="health"):
        return self.agent("claim","worker",accept=[operation])["job"]

    def finish(self, job, result):
        return self.agent("finish","worker",id=job["id"],claim=job["claim"],result=result)

    def test_missing_or_invalid_enrollment(self):
        jobs.PINS.unlink()
        self.assertFalse(self.owner("inbox")["jobs"])
        with self.assertRaises(Refused):
            self.request()
        for malformed in ("{", '["wrong"]', '{"builder":"wrong"}',
                          '{"builder":"nOneCNTRL","builder":"nTwoCNTRL"}',
                          '{"builder":"nOneCNTRL","worker":"nOneCNTRL"}'):
            jobs.PINS.write_text(malformed)
            with self.assertRaises(Refused):
                self.request()
            page = inbox.render({"prefix":"/entry"}, self.token, self.owner("inbox"),
                                approvals="Review route")
            self.assertIn("agent-pins.json", page)
            self.assertIn("Review route", page)

    def test_reject_expire_and_device_replacement(self):
        rid = self.request()
        self.assertIsNone(self.claim())
        with self.assertRaises(Refused):
            self.agent("approve",id=rid)
        with self.assertRaises(Refused):
            self.rpc("laptop","owner-jobs",session="forged",body=dict(action="approve",id=rid))
        with self.assertRaises(Refused):
            self.agent("status","staging",id=rid)
        self.owner("reject",id=rid)
        with self.assertRaises(Refused):
            self.owner("approve",id=rid)
        other = self.request("command",scope="disk-check")
        self.owner("approve",id=other)
        jobs.PINS.write_text(json.dumps(dict(self.pins,worker="nReplacementCNTRL")))
        with self.assertRaises(Refused):
            self.claim("command:disk-check")
        self.assertEqual(self.agent("status",id=other)["state"],"revoked")
        rid = self.request("service",scope="monitor.service")
        self.now += 1800
        self.assertEqual(self.agent("status",id=rid)["state"],"expired")

    def test_one_use_and_audit(self):
        rid = self.request()
        self.owner("approve",id=rid)
        self.assertIsNone(self.claim("service:ssh.service"))
        job = self.claim()
        self.assertIsNone(self.claim())
        with self.assertRaises(Refused):
            self.finish(job,"arbitrary output")
        self.finish(job,"online")
        with self.assertRaises(Refused):
            self.finish(job,"busy")
        self.assertEqual(self.agent("status",id=rid)["result"],"online")
        self.assertEqual([h["state"] for h in self.owner("inbox")["history"]],
                         ["completed","running","approved","pending"])

    def test_automation_and_revocation(self):
        rid = self.request("automation",scope="disk-check",interval=300)
        self.owner("approve",id=rid)
        job = self.claim("automation:disk-check")
        self.finish(job,"ok")
        self.assertIsNone(self.claim("automation:disk-check"))
        self.now += 300
        second = self.claim("automation:disk-check")
        self.assertNotEqual(second["claim"],job["claim"])
        with self.assertRaises(Refused):
            self.finish(job,"low")
        self.now += 3300
        with self.assertRaises(Refused):
            self.finish(second,"ok")
        self.assertEqual(self.agent("status",id=rid)["state"],"expired")

    def test_slot_exclusive_until_released(self):
        first = self.request("resource",scope="gpu")
        other = self.agent("request","staging",kind="resource",scope="gpu",target="worker")["id"]
        for rid in (first,other):
            self.owner("approve",id=rid)
        job = self.claim("resource:gpu")
        self.finish(job,"reserved")
        self.assertIsNone(self.claim("resource:gpu"))
        self.owner("revoke",id=job["id"])
        self.assertIsNotNone(self.claim("resource:gpu"))

    def test_invalid_operations_and_local_allowlist(self):
        for kind,scope in (("command","bash"),("service","-x.service"),("service","../a.service"),
                           ("resource","shell"),("transfer","../file"),("automation","ssh")):
            with self.assertRaises(Refused):
                self.request(kind,scope=scope)
        rid = self.request("service",scope="demo.service")
        self.owner("approve",id=rid)
        job = self.claim("service:demo.service")
        with patch("subprocess.run") as run:
            self.assertEqual(self.client["run_job"](job,["health"]),"failed")
            run.assert_not_called()
            run.return_value.returncode = 0
            self.assertEqual(self.client["run_job"](job,["service:demo.service"]),"active")
            self.assertEqual(run.call_args.args[0],["/usr/bin/systemctl","is-active","--","demo.service"])
        self.owner("revoke",id=rid)
        with self.assertRaises(Refused):
            self.finish(job,"active")

    def test_exact_artifact_no_replay_or_overwrite(self):
        raw = b"public sample"
        digest = hashlib.sha256(raw).hexdigest()
        rid = self.request("transfer",scope=digest,size=len(raw))
        data = base64.b64encode(raw).decode()
        with self.assertRaises(Refused):
            self.agent("upload",id=rid,data=data)
        self.owner("approve",id=rid)
        with self.assertRaises(Refused):
            self.agent("upload",id=rid,data="eA==")
        self.agent("upload",id=rid,data=data)
        page = inbox.render({"prefix":"/entry","page_token":"fixture"},self.token,self.owner("inbox"))
        self.assertNotIn(data,page)
        self.assertNotIn(self.token,page)
        self.assertIn(digest,page)
        job = self.claim("transfer")
        self.assertFalse(self.store.transfers)
        with patch.object(Path,"home",return_value=self.root):
            self.assertEqual(self.client["run_job"](job,["transfer"]),"received")
            with self.assertRaises(FileExistsError):
                self.client["run_job"](job,["transfer"])
            self.assertEqual((self.root/".local/share/valetkey/inbox"/(digest+".bin")).read_bytes(),raw)
        self.finish(job,"received")
        self.assertIsNone(self.claim("transfer"))

    def ssh_setup(self):
        self.pins["ops"] = "nOpsCNTRL"
        self.routes.write_text(self.routes.read_text() + """
trusted_value_nodes=["ops"]
[value.ssh-lab]
org="local"
item="ssh-lab"
nodes=["ops"]
""")
        self.ssh = runpy.run_path("client/ssh")["work"].__globals__
        self.ssh["CONFIG"] = self.routes.parent / "ssh.conf"
        self.ssh["CONFIG"].write_text("[lab]\naddress=192.168.2.9\nuser=operator\nroute=ssh-lab\norg=local\n")
        self.ssh["HOST_KEYS"] = self.routes.parent / "ssh_known_hosts"
        self.ssh["HOST_KEYS"].write_text("valetkey-lab ssh-ed25519 fixture\n")
        digest, _ = self.ssh["binding"]("lab", self.ssh["profile"]("lab"))
        self.fields = dict(target="lab", route="local/ssh-lab", scope="health", command="/usr/bin/uptime", fingerprint=digest)
        self.policy = self.routes.parent / "ssh-jobs.toml"
        self.policy.write_text(f"""[lab]
worker="ops"
stable="nOpsCNTRL"
agents=["builder"]
route="local/ssh-lab"
commands=["health","task-snapshot"]
fingerprint="{digest}"
""")

    def ssh_claim(self, **overrides):
        return self.agent("ssh-claim", "ops", **{**self.fields, **overrides})["job"]

    def test_ssh_preparation_rechecks_scope_rejection_and_binding(self):
        self.ssh_setup()
        who = next(iter(self.pins))
        body = dict(action="request", kind="ssh", target="lab", scope="health")
        for bad in (dict(target="unknown"), dict(scope="task-unknown"), dict(item="arbitrary")):
            with self.assertRaises(Refused):
                self.rpc(who, "ssh-prepare", body={**body, **bad})
        spec = self.rpc(who, "ssh-prepare", body=body)
        self.assertEqual((spec["org"], spec["item"]), ("local", "ssh-lab"))
        self.assertFalse(self.owner("inbox")["jobs"])
        self.routes.write_text(self.routes.read_text().replace('item="ssh-lab"', 'item="identity/notes"'))
        with self.assertRaises(Refused):
            self.rpc(who, "agent-jobs", body=body, ssh_binding=spec["binding"])
        spec = self.rpc(who, "ssh-prepare", body=body)
        self.assertEqual(spec["item"], "identity/notes")
        proof = dict(action="ssh-generate", target="lab", fingerprint=self.fields["fingerprint"],
                     binding=spec["binding"], route="local/ssh-lab")
        self.assertEqual(self.rpc("ops", "ssh-generator", body=proof), {"verified": True})
        for change in (dict(route="local/other"), dict(fingerprint="changed"), dict(binding="changed")):
            with self.assertRaises(Refused):
                self.rpc("ops", "ssh-generator", body={**proof, **change})
        with self.assertRaises(Refused):
            self.rpc(who, "ssh-generator", body=proof)
        with self.assertRaises(Refused):
            self.rpc(who, "agent-jobs", body=proof)
        job = self.rpc(who, "agent-jobs", body=body, ssh_binding=spec["binding"])
        self.owner("reject", id=job["id"])
        with self.assertRaises(Refused):
            self.rpc(who, "ssh-prepare", body=body)

    def test_ssh_owner_approval_and_trusted_worker(self):
        self.ssh_setup()
        import argparse
        from contextlib import redirect_stdout
        from io import StringIO
        parser = argparse.ArgumentParser()
        self.client["add_access"](parser.add_subparsers())
        opts = parser.parse_args(["access","ssh","lab","health"])
        out = StringIO()
        with patch.dict(opts.fn.__globals__, role=lambda:"agent", BASE="https://example.invalid",
                        job_call=lambda **body:self.agent(**body)), redirect_stdout(out):
            opts.fn(opts)
        rid = json.loads(out.getvalue().splitlines()[0])["id"]
        self.assertIsNone(self.ssh_claim())
        page = inbox.render({"prefix":"/entry","page_token":"fixture"}, self.token, self.owner("inbox"))
        for label in ("LAN SSH command", "health via ops", "/usr/bin/uptime", "Approve once"):
            self.assertIn(label, page)
        self.owner("approve", id=rid)
        self.assertIsNone(self.ssh_claim(scope="task-snapshot",command="/usr/local/libexec/valetkey/task-snapshot"))
        connect = Mock(return_value=0)
        with patch.dict(self.ssh, broker_origin=lambda:"https://example.invalid", connect=connect,
                        job_call=lambda origin, **body:self.rpc("ops","agent-jobs",body=body)), patch("time.time",return_value=self.now):
            self.assertIn("success", self.ssh["work"]("lab","health"))
            self.assertIsNone(self.ssh["work"]("lab","health"))
        connect.assert_called_once()
        self.assertEqual(connect.call_args.kwargs["operation"], "health")
        result = self.agent("status", id=rid)
        self.assertEqual((result["state"],result["result"]), ("completed","success"))
        self.assertFalse(set(result) & {"claim","fingerprint","route","data"})
        self.assertEqual([r["actor"] for r in self.owner("inbox")["history"]][:2], ["ops","ops"])

    def test_ssh_key_mode_requires_matching_profile_and_new_approval(self):
        self.ssh_setup()
        old = self.agent("request",kind="ssh",target="lab",scope="health")["id"]
        self.owner("approve",id=old)
        self.routes.write_text(self.routes.read_text().replace('item="ssh-lab"', 'item="ssh-lab-key/notes"'))
        self.assertEqual(self.agent("status",id=old)["state"],"revoked")
        conf = self.ssh["CONFIG"]
        conf.write_text(conf.read_text() + "auth = key\n")
        digest, _ = self.ssh["binding"]("lab",self.ssh["profile"]("lab"))
        self.policy.write_text(self.policy.read_text().replace(self.fields["fingerprint"], digest))
        rid = self.agent("request",kind="ssh",target="lab",scope="health")["id"]
        self.assertIn("SSH key",self.owner("inbox")["jobs"][0]["scope"])
        self.owner("approve",id=rid)
        with self.assertRaises(Refused):
            self.ssh_claim(fingerprint=digest)
        with self.assertRaises(Refused):
            self.ssh_claim(auth="key")
        run = Mock(return_value=0)
        with patch.dict(self.ssh, broker_origin=lambda:"https://example.invalid", connect=run,
                        job_call=lambda origin, **body:self.rpc("ops","agent-jobs",body=body)), patch("time.time",return_value=self.now):
            self.assertEqual(self.ssh["work"]("lab","health"), (rid,"success"))
        self.assertEqual(run.call_args.args[-1],"key")
        self.assertEqual(self.agent("status",id=rid)["state"],"completed")

    def test_ssh_denies_other_roles_commands_and_replay(self):
        self.ssh_setup()
        for fields in (dict(scope="health;id"),dict(scope="task-unlisted"),dict(target="other"),
                       dict(command="id"),dict(scope=["health"]),dict(interval=300)):
            with self.assertRaises(Refused):
                self.agent("request", **{"kind":"ssh","target":"lab","scope":"health",**fields})
        with self.assertRaises(Refused):
            self.agent("request","worker",kind="ssh",target="lab",scope="health")
        rid = self.agent("request", kind="ssh",target="lab",scope="health")["id"]
        self.owner("approve",id=rid)
        with self.assertRaises(Refused):
            self.agent("ssh-claim",**self.fields)
        with self.assertRaises(Refused):
            self.agent("claim","ops",accept=["ssh:health via ops"])
        for change in (dict(fingerprint="0"*64),dict(route="infra/ssh-lab"),dict(scope="other"),dict(command="id")):
            with self.assertRaises(Refused):
                self.ssh_claim(**change)
        self.pins["ops"]="nChangedCNTRL"
        with self.assertRaises(Refused):
            self.ssh_claim()
        self.pins["ops"]="nOpsCNTRL"
        job=self.ssh_claim()
        self.assertIsNone(self.ssh_claim())
        fields = dict(self.fields,id=rid,claim=job["claim"],result="failed")
        for change in (dict(result="stdout"),dict(claim="wrong"),dict(scope="task-snapshot")):
            with self.assertRaises(Refused):
                self.agent("ssh-finish","ops",**{**fields,**change})
        self.agent("ssh-finish","ops",**fields)
        with self.assertRaises(Refused):
            self.agent("ssh-finish","ops",**fields)
        self.assertEqual(self.agent("status",id=rid)["state"],"failed")

    def test_ssh_expiration_rejection_and_policy_change(self):
        self.ssh_setup()
        def ask():
            return self.agent("request", kind="ssh",target="lab",scope="health")["id"]
        rid = ask()
        self.owner("reject",id=rid)
        self.assertIsNone(self.ssh_claim())
        with self.assertRaises(Refused):
            ask()
        self.now += 1801
        # Test owner decisions directly after the synthetic browser session expires.
        def decide(action,rid):
            jobs.handle(self.store,"laptop",None,dict(action=action,id=rid),owner=True)
        for change in ("revoke","expire","policy","remove"):
            rid=ask()
            decide("approve",rid)
            if change=="revoke":
                decide("revoke",rid)
            elif change=="expire":
                self.now += 3600
            elif change=="policy":
                self.policy.write_text(self.policy.read_text().replace(',"task-snapshot"', ''))
            else:
                self.policy.unlink()
            self.assertEqual(self.agent("status",id=rid)["state"],"expired" if change=="expire" else "revoked")
            if self.policy.exists():
                self.assertIsNone(self.ssh_claim())
        with self.assertRaises(Refused):
            ask()

    def test_cli_round_trip_and_approval_boundary(self):
        import argparse
        from contextlib import redirect_stdout
        from io import StringIO
        parser = argparse.ArgumentParser()
        self.client["add_access"](parser.add_subparsers())
        def run(who,*argv):
            opts = parser.parse_args(["access",*argv])
            def call(method,path,body):
                self.assertEqual((method,path),("POST","/entry/v1/jobs"))
                return 200,json.dumps(self.rpc(who,"agent-jobs",body=body))
            output = StringIO()
            with patch.dict(opts.fn.__globals__,role=lambda:"agent",call=call,BASE="https://example.invalid"), redirect_stdout(output):
                opts.fn(opts)
            return output.getvalue()
        self.communication_policy()
        proposal = run("builder","connect","delegate","--hours","8")
        self.assertIn("Owner review:",proposal)
        self.assertEqual(self.owner("inbox")["jobs"][0]["hours"], 8)
        asked = run("builder","command","worker","disk-check")
        rid = json.loads(asked.splitlines()[0])["id"]
        self.assertIn("https://example.invalid/entry/",asked)
        self.assertEqual(run("worker","work","--accept","command:disk-check"),"")
        self.owner("approve",id=rid)
        self.assertIn(rid,run("worker","work","--accept","command:disk-check"))
        self.assertEqual(json.loads(run("builder","status",rid))["state"],"completed")

    def test_transfer_lost_on_restart_and_invalid_pin_refused(self):
        raw = b"fixture"
        rid = self.request("transfer",scope=hashlib.sha256(raw).hexdigest(),size=len(raw))
        self.owner("approve",id=rid)
        self.agent("upload",id=rid,data=base64.b64encode(raw).decode())
        self.store = self.open_store()
        self.assertIsNone(self.claim("transfer"))
        self.assertEqual(self.agent("status",id=rid)["state"],"failed")
        self.pins["builder"] = "nOtherCNTRL"
        with self.assertRaises(Refused):
            self.agent("status",id=rid)

    def test_file_links_refused(self):
        with patch.object(Path,"home",return_value=self.root):
            folder = self.root/".local/share/valetkey/outbox"
            folder.mkdir(parents=True)
            sample = folder/"fixture.bin"
            sample.write_bytes(b"public sample")
            (folder/"link.bin").symlink_to(sample)
            with self.assertRaises(OSError):
                self.client["artifact_file"]("link.bin")
            (folder/"alias.bin").hardlink_to(sample)
            with self.assertRaises(ValueError):
                self.client["artifact_file"]("alias.bin")
            with self.assertRaises(SystemExit):
                self.client["artifact_file"]("../fixture.bin")

    def communication_policy(self):
        path = self.routes.parent / "communications.toml"
        path.write_text("""
[peers]
"build/code" = "builder"
runner = "worker"
desk = "@service"
[profile.delegate]
source = "build/code"
target = "runner"
purposes = ["work"]
rights = ["history"]
replies = "brief"
max_hours = 8
[profile.reverse]
source = "desk"
target = "build/code"
purposes = ["information"]
[profile.notice]
source = "build/code"
target = "desk"
rights = ["notify", "remind"]
destinations = ["dashboard"]
""")
        return path

    def test_connection_approval_and_replacement(self):
        from broker.brokerlib import communication, connections
        path = self.communication_policy()
        self.enterContext(patch.object(communication.time, "time", side_effect=lambda:self.now))
        def active():
            return communication.snapshot(path.parent)["grants"]
        for fields in (dict(profile="reverse",hours=1), dict(profile="delegate",hours=24),
                       dict(profile="delegate",hours=1,rights=["chat"]),
                       dict(profile="delegate",hours=True), dict(profile="delegate",hours=1,who="worker")):
            with self.assertRaises(Refused):
                self.agent("connect",**fields)
        rid = self.agent("connect",profile="delegate",hours=8)["id"]
        self.assertFalse(active())
        with self.assertRaises(Refused):
            self.agent("approve", id=rid)
        ctx = {"prefix":"/entry","page_token":"test"}
        data = self.owner("inbox")
        html = inbox.render(ctx, self.token, data)
        self.assertIn("Approve for 8 hours", html)
        self.assertIn("delegate tasks", html)
        self.assertNotIn(self.pins["builder"],html)
        self.assertIn("desk → build/code", connections.render(data, "/entry", "csrf", "token"))
        self.owner("approve",id=rid)
        self.assertEqual(self.agent("status",id=rid)["state"], "approved")
        self.assertIsNone(self.claim())
        self.assertEqual(active()["build/code>runner"]["generation"], rid)
        self.assertNotIn("runner>build/code",active())
        new = self.agent("connect",profile="delegate",hours=1)["id"]
        self.owner("approve",id=new)
        self.assertEqual(self.agent("status",id=rid)["state"], "superseded")
        self.assertEqual(active()["build/code>runner"]["generation"], new)
        pending = self.agent("connect",profile="delegate",hours=1)["id"]
        self.owner("revoke",id=new)
        self.assertFalse(active())
        with self.assertRaises(Refused):
            self.owner("approve",id=pending)
        self.assertEqual(self.owner("inbox")["history"][0]["state"],"revoked")

    def test_connection_expiry_and_binding(self):
        from broker.brokerlib import communication
        path = self.communication_policy()
        self.enterContext(patch.object(communication.time, "time", side_effect=lambda:self.now))
        def active():
            return communication.snapshot(path.parent)["grants"]
        rid = self.owner("connect",profile="reverse",hours=1)["id"]
        self.owner("approve",id=rid)
        self.assertIn("desk>build/code",active())
        notice = self.agent("connect",profile="notice",hours=1)["id"]
        self.owner("approve",id=notice)
        self.assertEqual(active()["build/code>desk"]["purposes"],[])
        path.write_text(path.read_text().replace("dashboard","alerts"))
        self.assertEqual(set(active()),{"desk>build/code"})
        jobs.PINS.write_text(json.dumps(dict(self.pins,builder="nChangedCNTRL")))
        self.assertFalse(active())
        jobs.PINS.write_text(json.dumps(self.pins))
        self.now += 3600
        self.assertFalse(active())
        self.assertEqual(self.agent("status",id=notice)["state"],"expired")

    def test_connection_reject_and_bad_policy(self):
        path = self.communication_policy()
        rid = self.agent("connect",profile="notice",hours=1)["id"]
        self.owner("reject",id=rid)
        with self.assertRaises(Refused):
            self.agent("connect",profile="notice",hours=1)
        path.write_text(path.read_text().replace('"notify", ',''))
        self.request()
        data = self.owner("inbox")
        self.assertTrue(data["communication_error"])
        self.assertEqual(len(data["jobs"]),1)

    def test_connection_cannot_be_approved_after_policy_change(self):
        path = self.communication_policy()
        rid = self.agent("connect",profile="notice",hours=1)["id"]
        path.write_text(path.read_text().replace("dashboard","other"))
        with self.assertRaises(Refused):
            self.owner("approve",id=rid)
        self.assertEqual(self.agent("status",id=rid)["state"],"revoked")
        reverse = self.owner("connect",profile="reverse",hours=1)["id"]
        self.now += 301
        self.assertIn(reverse, [job["id"] for job in self.owner("inbox")["jobs"]])
        self.now += 299  # A worker read does not renew the owner's ten-minute idle timer.
        with self.assertRaisesRegex(Refused, "Sign in again"):
            self.owner("approve",id=reverse)
