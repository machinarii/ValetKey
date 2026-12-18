import unittest
import runpy

from broker.brokerlib import workload_page
from broker.brokerlib.approvals import Refused
from broker.tests import test_machine_jobs

CONFIG = """
[passthrough]
laptop="nOwnerCNTRL"
tablet="nTabletCNTRL"
[agents.reader]
node="builder"
stable="nOneCNTRL"
bundles=["reports"]
[bundles.reports]
routes=["local/reports"]
methods=["GET"]
"""


class Access(unittest.TestCase):
    setUpStore = test_machine_jobs.MachineJobs.setUpStore
    open_store = test_machine_jobs.MachineJobs.open_store
    enroll = test_machine_jobs.MachineJobs.enroll
    rpc = test_machine_jobs.MachineJobs.rpc

    def setUp(self):
        test_machine_jobs.MachineJobs.setUp(self)
        self.routes.write_text(self.routes.read_text() + """
[api.reports]
org="local"
item="reports-key"
upstream="https://reports.example.com"
auth="Bearer {}"
methods=["GET","POST"]
paths=["/reports"]
nodes=["builder"]
""")
        self.cfg = self.root / "workloads.toml"
        self.cfg.write_text(CONFIG)

    def owner(self, action="view", **fields):
        return self.rpc("laptop", "workload-admin", session=self.token, body=dict(action=action, **fields))

    def start(self):
        binding = self.owner()["agents"]["reader"]["options"]["reports"]
        self.owner("start", name="reader", bundle="reports", ttl="900", binding=binding)

    def check(self, route="local/reports", method="GET", who="builder"):
        return self.rpc(who, "workload-check", body=dict(route=route, method=method))

    def test_scope_and_revoke(self):
        self.assertFalse(self.check())
        self.start()
        self.assertTrue(self.check())
        self.assertFalse(self.check(method="POST"))
        for route in ("local/value", "infra/reports", "entry/", "other/v1", "local/private-text"):
            self.assertFalse(self.check(route))
        data = self.owner()
        self.assertNotIn("private-text", str(data))
        self.assertEqual(data["routes"][0]["last"], self.now)
        page = workload_page.render(data, "/entry", "csrf", "test")
        self.assertIn('name="action" value="revoke"', page)
        self.assertIn(">End session</button>", page)
        self.owner("revoke", name="reader", expires=str(self.now+900))
        self.assertFalse(self.check())

    def test_expire_and_pins(self):
        self.start()
        self.assertFalse(self.check(who="staging"))
        self.assertTrue(self.check("entry/", who="laptop"))
        self.assertFalse(self.check(who="laptop"))
        self.pins["builder"] = "nReplacementCNTRL"
        self.assertFalse(self.check())
        self.pins["builder"] = "nOneCNTRL"
        self.now += 900
        self.assertFalse(self.check())
        with self.assertRaises(Refused):
            self.owner()

    def test_preflight(self):
        module = runpy.run_path("broker/tools/check-workloads.py")
        check = module["check"]
        check(self.root)
        self.cfg.write_text(CONFIG.replace("local/reports", "local/value"))
        with self.assertRaises(module["Refused"]):
            check(self.root)

    def test_egress(self):
        rules = runpy.run_path("broker/tools/workload-egress.py")["rules"]
        output = rules(1500, "100.64.0.1")
        self.assertIn('oifname "tailscale0" ip daddr 100.64.0.1 tcp dport 443 accept', output)
        self.assertIn("meta skuid 1500 counter drop", output)
        for args in [(0, "100.64.0.1"), (1100, "1.1.1.1"), (1100, "100.64.0.1; drop")]:
            with self.assertRaises(ValueError):
                rules(*args)

    def test_staleness(self):
        from broker.brokerlib.workloads import handle
        self.assertFalse(self.owner()["routes"][0]["stale"])
        self.now += 31*86400
        data = handle(self.store, "laptop", "nOwnerCNTRL", {"action":"view"}, owner=True)
        self.assertTrue(data["routes"][0]["stale"])
        self.assertIsNone(data["routes"][0]["last"])

    def test_policy_drift(self):
        self.start()
        self.routes.write_text(self.routes.read_text().replace("/reports\"]", "/other\"]"))
        self.assertFalse(self.check())
        self.cfg.write_text(CONFIG.replace("nOneCNTRL", "nTabletCNTRL"))
        with self.assertRaises(Refused):
            self.check()
