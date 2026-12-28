"""Name migration uses only the isolated fake vault in broker/run-security-tests."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from broker import broker_entry
from broker.brokerlib import name_cleanup as cleanup, routes
from broker.brokerlib.bwclient import Bw, BwError
from broker.brokerlib.requests_store import RequestsStore
from broker.tests import support


def fixture(name, org="local", collection=None, **fields):
    return dict(id="id-" + name, type=1, name=name, organizationId=org,
                collectionIds=[collection or org + "-parent"],
                login={"password": "synthetic"}, notes="fixture", **fields)


class NameCleanup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.requests = root / "requests.json"
        self.marker = root / cleanup.MARKER
        self.state = root / "fake.json"
        self.routes = root / "routes.toml"
        self.routes.write_text("")
        self.orgs = {org: {"org_id": org, "collections": {org+"-broker-collection": org+"-parent"}}
                     for org in routes.ORGS}
        self.orgs["infra"]["collections"]["infra-broker-collection/shop"] = "shop"
        self.collections = [dict(id=cid, name=coll, organizationId=org)
                            for org, block in self.orgs.items() for coll, cid in block["collections"].items()]
        self.store = RequestsStore(self.requests)
        self.entry = broker_entry.Entry(self.store, self.orgs, {}, "", "unused",
                                        support.fresh_env(str(self.state)), lambda: 0)
        self.entry.refresh = Mock()

    def run_cleanup(self):
        output = io.StringIO()
        with redirect_stdout(output):
            cleanup.run_pending({"entry": self.entry, "routes_path": self.routes}, self.requests)
        self.assertNotIn("synthetic", output.getvalue())
        self.assertNotIn("id-", output.getvalue())
        self.assertNotIn("Reports", output.getvalue())
        return output.getvalue()

    def test_only_after_setup_then_safe_to_repeat(self):
        original = [fixture("Reports_API Key"), fixture("DB-Key-Shop-QA", "infra", "shop")]
        support.write_state(self.state, dict(status="locked", items=original, collections=self.collections))
        self.assertEqual(self.run_cleanup(), "")
        for count in (2, 0):
            self.marker.touch()
            self.assertIn(f"{count} renamed, 0 need review", self.run_cleanup())
            self.assertFalse(self.marker.exists())
            state = json.loads(self.state.read_text())
            self.assertEqual(state["status"], "locked")
            self.assertEqual(state["items"], [dict(original[0], name="reports-api-key"),
                                              dict(original[1], name="db-key-shop-qa")])
        self.assertEqual(self.entry.refresh.call_count, 2)

    def test_failure_stops_and_relocks_without_logging_names(self):
        for failure in ("sync", "edit item"):
            items = [fixture("Reports Key")]
            support.write_state(self.state, dict(items=items, collections=self.collections, fail=[failure]))
            self.marker.touch()
            self.assertIn("stopped", self.run_cleanup())
            state = json.loads(self.state.read_text())
            self.assertEqual(state["status"], "locked")
            self.assertEqual(state["items"], items)
            self.assertEqual(self.run_cleanup(), "")

    def test_drift_before_edit(self):
        bw = Bw()
        bw.get_item = Mock(return_value=fixture("changed"))
        bw._run = Mock()
        with self.assertRaises(BwError):
            bw.rename_item("id-changed", "new", expected=fixture("old"))
        bw._run.assert_not_called()

    def test_fresh_collision_and_failed_verification(self):
        old = fixture("Reports Key")
        other = fixture("reports-key")
        for snapshots, edited in (([[old], [], [old, other]], False), ([[old], [], [old], [old]], True)):
            with patch.object(cleanup, "Bw") as factory:
                bw = factory.return_value
                bw.list_items.side_effect = snapshots
                bw.list_collections.return_value = self.collections
                self.marker.touch()
                self.assertIn("stopped", self.run_cleanup())
                self.assertEqual(bw.rename_item.called, edited)
                bw.lock.assert_called_once()

    def plan(self, items, org="local", policy=None):
        return cleanup.plan(org, self.orgs[org], items, policy or routes.Routes(), self.store, cleanup.RENAMES)[0]

    def test_collisions_backups_conflicts_and_unmanaged_collections(self):
        self.store.create("pending", "local", None, "password", "", False)
        items = [fixture(n) for n in ("EXAMPLE", "example", "Two Names", "Two_Names", "PENDING",
                                        "Key", "key-backup-20261227", "old-backup-20260101-123456",
                                        "Old", "bad/name", "Claude_Code_OAuth_Example")]
        items += [fixture("Other", collection="elsewhere"), fixture("Read Only", edit=False),
                  fixture("Many"), fixture("Same"), dict(fixture("Same"), id="second")]
        items[-3]["collectionIds"].append("elsewhere")
        self.assertEqual(self.plan(items), [])
        self.assertEqual(self.plan([fixture("KEY-DEV", "infra", "shop")], "infra"), [])

    def test_routes_cover_notes_additional_headers_wildcards_and_fnox(self):
        def api(name, ref, **kw):
            return routes.ApiRoute(name, "local", ref, "https://api.example.com",
                                   "Bearer {}", ["GET"], ["/"], ["agent"], **kw)
        policy = routes.Routes(api={"one": api("one", "key/notes", also={"X-Other": "more/notes"}),
                                    "two": api("two", "sample")},
                               projects={"p": routes.ProjectRoute("p", "local", [], ["*-shop-qa"])})
        for name in ("key", "more"):
            self.assertEqual(cleanup.routes_using(policy, name, "local"), ["one"])
            self.assertFalse(cleanup.routes_using(policy, name, "infra"))
        self.assertEqual(self.plan([fixture(n) for n in ("KEY", "MORE", "DB_Shop_QA", "SAMPLE_New")],
                                   policy=policy), [])

    def test_named_migration_is_scoped_and_does_not_break_old_references(self):
        with patch.dict(cleanup.RENAMES, {("local", "service-old"): "service"}):
            old = fixture("service-old")
            self.assertEqual(self.plan([old]), [(old, "service")])
            self.assertFalse(self.plan([old, fixture("service")]))
            self.assertFalse(self.plan([fixture("service-old", "infra")], "infra"))
            policy = routes.Routes(values={"used": routes.ValueRoute("used", "local", "service-old", [])})
            self.assertFalse(self.plan([old], policy=policy))

    def test_local_policy_is_optional_and_validated_before_unlock(self):
        self.assertIsNone(cleanup.parse_mappings({"enabled": False}))
        policy = cleanup.parse_mappings({"infra": {"old-id": "new-id"}})
        self.assertEqual(policy["infra", "old-id"], "new-id")
        for cfg in ({"infra": {"a": "b", "b": "c"}}, {"other": {}},
                    {"local": {"a": "c", "b": "c"}}, {"local": {"a": "b-backup-20260518"}},
                    {"local": {"a": "claude-code-oauth-devbox"}}, {"local": {"a": "A"}}):
            with self.assertRaises(ValueError):
                cleanup.parse_mappings(cfg)
        policy_file = self.routes.with_name("name-cleanup.toml")
        policy_file.write_text('[local]\nold = "new"\n')
        policy_file.chmod(0o666)
        with patch.object(cleanup, "Bw") as factory:
            self.marker.touch()
            self.assertIn("stopped", self.run_cleanup())
            factory.assert_not_called()

    def test_alias_and_formatting_cannot_converge_on_same_name(self):
        with patch.dict(cleanup.RENAMES, {("local","old"): "new"}):
            self.assertEqual(self.plan([fixture("old"), fixture("NEW")]), [])

    def test_setup_to_first_entry_start(self):
        # Exercise the installer's actual enrollment block against a disposable home.
        import subprocess
        script = (Path(broker_entry.__file__).parent / "setup.sh").read_text()
        snippet = script.split("# Queue only on a broker", 1)[1].split("\n", 1)[1]
        snippet = snippet.split('\nif [ -f "$credstore/bw-unlock-entry"', 1)[0]
        snippet = snippet.replace("/var/lib/valetkey-broker-entry/", str(self.marker.parent)+"/")
        stub = 'step() { shift; "$@"; }\nskip() { :; }\nrunuser() { shift 3; "$@"; }\n'
        for rc, tls, queued in [(1, "yes", False), (0, "no", False), (0, "yes", True)]:
            subprocess.run(["bash", "-eu", "-c", stub + snippet],
                           env={"rc": str(rc), "cert_ok": tls, "PATH": "/usr/bin:/bin"}, check=True)
            self.assertEqual(self.marker.is_file(), queued)
        support.write_state(self.state, dict(items=[fixture("Reports API KEY")], collections=self.collections))
        server = Mock(ctx={"entry": self.entry, "routes_path": self.routes},
                      server_address=("127.0.0.1", 0))
        threads = []
        real_thread = broker_entry.threading.Thread

        def record_thread(**kw):
            threads.append(real_thread(**kw))
            return threads[-1]

        with (patch.object(broker_entry, "build_server", return_value=server),
              patch.object(broker_entry, "parse_args", return_value=Mock(state=self.requests)),
              patch.object(broker_entry.threading, "Thread", side_effect=record_thread),
              redirect_stdout(io.StringIO())):
            broker_entry.main([])
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())
        self.assertFalse(self.marker.exists())
        self.assertEqual(json.loads(self.state.read_text())["items"][0]["name"], "reports-api-key")

    def test_in_use_items_cannot_be_trashed(self):
        self.routes.write_text('[api.reports]\norg="local"\nitem="reports-key/notes"\n'
                               'upstream="https://api.example.com"\nauth="Bearer {}"\n'
                               'methods=["GET"]\npaths=["/v1"]\nnodes=["agent"]\n'
                               'also = { X-Second = "second-key/notes" }\n')
        with patch.object(broker_entry, "Bw") as writer:
            for name in ("reports-key", "second-key"):
                result = self.entry.remove_item(name, "local", self.routes)
                self.assertIn("route reports uses it", result)
            writer.assert_not_called()

    def test_changed_collection_stops_before_writing(self):
        items = [fixture("Reports API KEY")]
        support.write_state(self.state, dict(items=items, collections=self.collections[1:]))
        self.marker.touch()
        self.assertIn("stopped", self.run_cleanup())
        self.assertEqual(json.loads(self.state.read_text())["items"], items)
