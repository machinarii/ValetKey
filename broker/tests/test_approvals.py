import base64
import json
import sqlite3
import secrets
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

from broker import approval_worker
from broker.brokerlib.approval_rpc import USED_CODE, WRONG_CODE
from broker.brokerlib.approvals import Approvals, Refused, totp
from broker.brokerlib.routes import load_routes

SPEC = dict(name="reports", org="local", upstream="https://reports.example.com",
            item="reports-api-key", methods=["GET"], paths=["/v1/reports"])


def console_login(store, call, code):
    password = secrets.token_hex(16)
    approval_worker.dispatch(store, None, dict(op="set-console-password", password=password), True)
    challenge = call("console-password", password=password)["challenge"]
    return call("console-login", challenge=challenge, code=code)["session"]


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "approved-routes.d").mkdir()
        self.routes = self.root / "routes.toml"
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\n')
        self.owners = self.root / "entry.toml"
        self.owners.write_text('owner_nodes=["laptop","tablet"]\ntailnet_name="broker.test.ts.net"\n')
        self.now = 1710000000
        self.install = Mock(return_value=True)
        self.store = self.open_store()

    def open_store(self):
        store = Approvals(self.root / "test.sqlite", bytes(range(32)), self.routes, self.owners,
                          self.install, clock=lambda: self.now)
        self.addCleanup(store.db.close)
        return store

    def enroll(self):
        rid = self.store.open_pairing("laptop")
        with self.assertRaises(Refused):
            self.store.pair("tablet", rid)
        uri = urlsplit(self.store.pair("laptop", rid))
        self.assertEqual((uri.scheme, uri.netloc), ("otpauth", "totp"))
        params = parse_qs(uri.query)
        self.assertEqual(params["issuer"], ["ValetKey"])
        seed = base64.b32decode(params["secret"][0])
        self.store.pair("laptop", rid, totp(seed, self.now // 30))
        with self.assertRaises(Refused):
            self.store.pair("laptop", rid)
        return seed

    def settings_fixture(self):
        seed = self.enroll()
        self.now += 60
        password = secrets.token_hex(16)
        approval_worker.dispatch(self.store, None, dict(op="set-console-password", password=password), True)
        identity = Mock()

        def call(op, who="laptop", **fields):
            identity.device.return_value = (who, False, "stable-" + who)
            return approval_worker.dispatch(self.store, identity, dict(op=op, peer="100.64.0.1", **fields), False)

        challenge = call("console-password", password=password)["challenge"]
        token = call("console-login", challenge=challenge, code=totp(seed, self.now//30), browser="Firefox")["session"]

        def settings(action, **fields):
            return call("console-settings", session=token, form=dict(action=action, **fields))

        return password, seed, call, token, settings

    def test_only_authenticated_navigation_resets_idle_timeout(self):
        _, _, call, token, _ = self.settings_fixture()
        self.now += 599
        self.assertFalse(call("console-check", session="invalid", navigate=True)["signed_in"])
        self.assertEqual(call("console-check", session=token)["remaining"], 1)
        self.assertEqual(call("console-check", session=token, navigate=True)["remaining"], 600)
        self.now += 599
        self.assertEqual(call("console-check", session=token)["remaining"], 1)
        self.now += 1
        self.assertFalse(call("console-check", session=token, navigate=True)["signed_in"])
        self.now -= 1
        self.assertFalse(call("console-check", session=token, navigate=True)["signed_in"])

    def test_device_preferences_and_idle_timeout(self):
        from broker.brokerlib import console
        password, seed, call, token, settings = self.settings_fixture()
        with self.assertRaises(Refused):
            call("console-settings", session="", form=dict(action="view"))
        initial = settings("view")
        self.assertEqual((initial["minutes"], initial["zone"]), (10, "UTC"))
        self.assertEqual(initial["devices"][0]["browser"], "Firefox")
        for minutes, zone, mode in (("0", "UTC", "logout"), ("15", "../zone", "lock"), ("1", "UTC", "none")):
            with self.assertRaises(Refused):
                settings("preferences", minutes=minutes, zone=zone, mode=mode)
        settings("preferences", minutes="15", zone="America/Los_Angeles", mode="lock")
        self.now += 120
        state = call("console-check", session=token)
        self.assertEqual((state["remaining"], state["action"]), (480, "lock"))
        zone = console.display_zone.set(state["zone"])
        try:
            self.assertEqual(console.timestamp(1704067200), "31 Dec 16:00 PST")
            self.assertEqual(console.timestamp(1719792000), "30 Jun 17:00 PDT")
        finally:
            console.display_zone.reset(zone)
        self.now += 480
        with self.assertRaises(Refused):
            settings("view")
        self.store = self.open_store()
        challenge = call("console-password", password=password)["challenge"]
        result = call("console-login", challenge=challenge, code=totp(seed, self.now//30))
        self.assertEqual(result["ttl"], 900)
        self.assertFalse(call("console-check", session=token)["signed_in"])
        view = call("console-settings", session=result["session"], form={"action": "view"})
        self.assertEqual(view["devices"][0]["first"], initial["devices"][0]["first"])
        call("console-settings", session=result["session"],
             form=dict(action="preferences", minutes="1", zone="UTC", mode="logout"))
        self.now += 59
        self.assertEqual(call("console-check", session=result["session"], navigate=True)["remaining"], 60)
        self.now += 60
        self.assertFalse(call("console-check", session=result["session"], navigate=True)["signed_in"])

    def test_single_use_recovery_and_device_revocation(self):
        password, _, call, token, settings = self.settings_fixture()
        ticket = self.store.open_pairing("tablet")
        other = self.store.seed("tablet", ticket)
        self.store.pair("tablet", ticket, totp(other, self.now//30))
        self.now += 60
        with self.assertRaises(Refused):
            settings("recover", current="incorrect")
        old = settings("recover", current=password)["code"]
        backup = settings("recover", current=password)["code"]

        def challenge(who="laptop"):
            return call("console-password", who, password=password)["challenge"]

        with self.assertRaises(Refused):
            call("console-login", "tablet", recovery=backup, challenge=challenge("tablet"))
        second = call("console-login", "tablet", code=totp(other, self.now//30), challenge=challenge("tablet"))
        pending = challenge("tablet")
        self.assertEqual(sum(d["active"] for d in settings("view")["devices"]), 2)
        settings("signout-others")
        self.assertFalse(call("console-check", "tablet", session=second["session"])["signed_in"])
        with self.assertRaises(Refused):
            call("console-login", "tablet", code=totp(other, self.now//30+1), challenge=pending)
        with self.assertRaises(Refused):
            call("console-login", recovery=old, challenge=challenge())
        self.assertNotIn(backup, json.dumps(settings("view")))
        self.assertIn("session", call("console-login", recovery=backup, challenge=challenge()))
        with self.assertRaises(Refused):
            call("console-login", recovery=backup, challenge=challenge())
        self.assertFalse(call("console-check", session=token)["signed_in"])

    def test_change_password_validation_and_revocation(self):
        password, seed, call, token, settings = self.settings_fixture()
        updated = secrets.token_hex(16)
        with self.assertRaises(Refused):
            settings("password", current="incorrect", new=updated, confirm=updated)
        with self.assertRaises(Refused):
            settings("password", current=password, new=password, confirm=password)
        with self.assertRaises(Refused):
            settings("password", current=password, new=updated, confirm=secrets.token_hex(16))
        challenge = call("console-password", password=password)["challenge"]
        settings("password", current=password, new=updated, confirm=updated)
        self.assertFalse(call("console-check", session=token)["signed_in"])
        with self.assertRaises(Refused):
            call("console-password", password=password)
        with self.assertRaises(Refused):
            call("console-login", challenge=challenge, code=totp(seed, self.now//30+1))
        self.assertIn("challenge", call("console-password", password=updated))

    def test_passkey_requires_registration_and_current_pairing(self):
        from broker.brokerlib import passkeys
        password, seed, call, token, settings = self.settings_fixture()
        with self.assertRaises(Refused):
            settings("register", response="{}")
        if passkeys.Fido2Server:
            options = settings("enroll", current=password)["options"]
            self.assertEqual(options["user"]["displayName"], "laptop")
            self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
            with self.assertRaises(Refused):
                settings("register", response="{}")
        else:
            with self.assertRaises(Refused):
                settings("enroll", current=password)
        recovery = settings("recover", current=password)["code"]
        rid = settings("pair", current=password)["ticket"]
        self.assertTrue(call("console-check", session=token)["signed_in"])
        self.now += 60
        self.store.pair("laptop", rid, totp(self.store.seed("laptop", rid), self.now//30))
        self.assertFalse(call("console-check", session=token)["signed_in"])
        challenge = call("console-password", password=password)["challenge"]
        with self.assertRaises(Refused):
            call("console-login", challenge=challenge, recovery=recovery)

    def test_console_session_binding_replay_expiry_and_logout(self):
        seed = self.enroll()
        identity = Mock()
        identity.device.return_value = ("laptop",False,"nTestCNTRL")
        def call(op,**fields):
            msg = dict(op=op,peer="127.0.0.1",**fields)
            return approval_worker.dispatch(self.store,identity,msg,False)
        self.now += 30
        code = totp(seed,self.now//30)
        password = secrets.token_hex(16)
        with self.assertRaisesRegex(Refused, "Set a password"):
            call("console-password", password=password)
        with self.assertRaisesRegex(Refused, "broker console"):
            call("set-console-password", password=password)
        def reset(value):
            approval_worker.dispatch(self.store, None, dict(op="set-console-password", password=value), True)
        with self.assertRaisesRegex(Refused, "15 to 256"):
            reset("short")
        reset(password)
        with self.assertRaises(Refused):
            call("console-login", code=code)
        challenge = call("console-password", password=password)["challenge"]
        self.assertFalse(call("console-check", session=challenge)["signed_in"])
        identity.device.return_value = ("laptop", False, "nOtherCNTRL")
        with self.assertRaises(Refused):
            call("console-login", challenge=challenge, code=code)
        identity.device.return_value = ("laptop", False, "nTestCNTRL")
        with self.assertRaisesRegex(Refused, "wrong code"):
            call("console-login", challenge=challenge, code="invalid")
        token = call("console-login", challenge=challenge, code=code)["session"]
        with self.assertRaisesRegex(Refused, "expired"):
            call("console-login", challenge=challenge, code=code)
        for op in ("approve", "reject", "review", "pending"):
            with self.assertRaisesRegex(Refused, "Sign in"):
                call(op, code=code, id="a" * 40)
        for op in ("native-sessions",):
            with self.assertRaises(Refused):
                call(op)
            self.assertIn("rows",call(op,session=token))
        identity.device.return_value = ("laptop",False,"nOtherCNTRL")
        self.assertFalse(call("console-check",session=token)["signed_in"])
        identity.device.return_value = ("laptop",False,"nTestCNTRL")
        rid = self.store.propose("devbox", SPEC)
        with self.assertRaises(Refused):
            call("approve",id=rid,session="invalid",session_verified=True)
        self.now += 599
        self.assertTrue(call("console-check",session=token)["signed_in"])
        self.assertIn("Access approved",call("approve",id=rid,session=token))
        self.now += 1
        for op in ("approve", "native-sessions"):
            with self.assertRaises(Refused):
                call(op,session=token,id=rid)
        self.assertFalse(call("console-check",session=token)["signed_in"])
        challenge = call("console-password", password=password)["challenge"]
        self.now += 120
        with self.assertRaisesRegex(Refused, "expired"):
            call("console-login", challenge=challenge, code=totp(seed, self.now//30))
        challenge = call("console-password", password=password)["challenge"]
        token = call("console-login", challenge=challenge, code=totp(seed, self.now//30))["session"]
        challenge = call("console-password", password=password)["challenge"]
        reset(secrets.token_hex(16))
        self.assertFalse(call("console-check", session=token)["signed_in"])
        with self.assertRaisesRegex(Refused, "expired"):
            call("console-login", challenge=challenge, code=code)
        self.now += 30
        token = console_login(self.store, call, totp(seed, self.now//30))
        call("console-logout",session=token)
        self.assertFalse(call("console-check",session=token)["signed_in"])

    def pair_tablet(self):
        ticket = self.store.open_pairing("tablet")
        seed = self.store.seed("tablet", ticket)
        self.store.pair("tablet", ticket, totp(seed, self.now // 30))
        return seed

    def test_one_owner_password_independent_devices_and_global_reset(self):
        laptop = self.enroll()
        identity = Mock()
        def call(device, op, **fields):
            identity.device.return_value = (device, False, "stable-" + device)
            return approval_worker.dispatch(self.store, identity, dict(op=op, peer="127.0.0.1", **fields), False)

        password = secrets.token_hex(16)
        approval_worker.dispatch(self.store, None, dict(op="set-console-password", password=password), True)
        with self.assertRaisesRegex(Refused, "approval pair tablet"):
            call("tablet", "console-password", password=password)
        with self.assertRaisesRegex(Refused, "Registered approver"):
            call("devbox", "console-password", password=password)
        tablet = self.pair_tablet()
        self.now += 30
        devices = {"laptop": laptop, "tablet": tablet}
        challenges = {d: call(d, "console-password", password=password)["challenge"] for d in devices}
        with self.assertRaisesRegex(Refused, "expired"):
            call("tablet", "console-login", challenge=challenges["laptop"], code=totp(tablet, self.now // 30))
        sessions = {d: call(d, "console-login", challenge=challenges[d], code=totp(seed, self.now // 30))["session"]
                    for d, seed in devices.items()}
        for device, token in sessions.items():
            self.assertTrue(call(device, "console-check", session=token)["signed_in"])
        self.assertFalse(call("tablet", "console-check", session=sessions["laptop"])["signed_in"])

        challenges = {d: call(d, "console-password", password=password)["challenge"] for d in devices}
        new = secrets.token_hex(16)
        approval_worker.dispatch(self.store, None, dict(op="set-console-password", password=new), True)
        self.now += 30
        for device, token in sessions.items():
            self.assertFalse(call(device, "console-check", session=token)["signed_in"])
            with self.assertRaisesRegex(Refused, "expired"):
                call(device, "console-login", challenge=challenges[device], code=totp(devices[device], self.now // 30))
            with self.assertRaisesRegex(Refused, "Incorrect password"):
                call(device, "console-password", password=password)
            self.assertIn("challenge", call(device, "console-password", password=new))

    def test_password_limit_persists_across_devices_and_worker_restarts(self):
        self.enroll()
        self.pair_tablet()
        password = secrets.token_hex(16)
        approval_worker.dispatch(self.store, None, dict(op="set-console-password", password=password), True)
        identity = Mock()
        identity.device.return_value = ("laptop", False, "nTestCNTRL")
        def attempt(store, value):
            return approval_worker.dispatch(store, identity, dict(op="console-password", password=value,
                                                                   peer="127.0.0.1"), False)
        for _ in range(5):
            with self.assertRaisesRegex(Refused, "Incorrect password"):
                attempt(self.store, "incorrect")
        reopened = self.open_store()
        identity.device.return_value = ("tablet", False, "nTabletCNTRL")
        with self.assertRaises(Refused) as error:
            attempt(reopened, password)
        self.assertEqual(error.exception.status, 429)
        self.now += 300
        self.assertIn("challenge", attempt(reopened, password))

    def signed_owner(self, seed):
        identity = Mock()
        identity.device.return_value = ("laptop", False, "nTestCNTRL")
        def call(op, **fields):
            return approval_worker.dispatch(self.store, identity, dict(op=op, peer="127.0.0.1", **fields), False)
        self.now += 30
        return identity, console_login(self.store, call, totp(seed, self.now//30))

    def test_a_pairing_link_says_when_it_runs_out(self):
        ticket = self.store.open_pairing("laptop")
        self.assertEqual(self.store.pairing_expires("laptop", ticket), self.now + 600)
        self.assertEqual(self.store.pairing_expires("laptop", "0" * 40), 0)
        owner = Mock()
        owner.identity.return_value = ("laptop", False)
        view = approval_worker.dispatch(self.store, owner, dict(op="pair-view", peer="127.0.0.1", id=ticket), False)
        self.assertEqual((view["uri"][:15], view["expires"]), ("otpauth://totp/", self.now + 600))

    def test_home_includes_pending_proposals_across_machines_in_deadline_order(self):
        for i in range(21):
            self.store.db.execute("INSERT INTO proposal VALUES(?,?,?,?,?,NULL)",
                (f"{i:040x}",f"agent-{i}",json.dumps(SPEC),self.now+i,"pending"))
        self.store.propose("devbox", SPEC)
        summary = self.store.pending("laptop",overview=True)
        self.assertEqual(summary["total"],21)
        self.assertEqual([p["expires"] for p in summary["items"]],
                         [self.now+i for i in range(1,21)]+[self.now+900])
        with self.assertRaises(Refused):
            self.store.pending("devbox",overview=True)

    def test_api_review_summary_is_owner_only(self):
        rid = self.store.propose("devbox", SPEC)
        summary = self.store.pending("laptop", overview=True)
        self.assertEqual(summary["total"],1)
        self.assertGreater(summary["items"][0]["expires"],self.now)
        self.assertEqual(summary["items"][0]["spec"],{"name": SPEC["name"]})
        self.assertEqual(self.store.pending("laptop"), [dict(id=rid,node="devbox",
            spec={"name": SPEC["name"], "upstream": SPEC["upstream"]})])
        self.assertEqual(self.store.updates_waiting("devbox"), [])

    def test_totp_reference_and_activation(self):
        self.assertEqual(totp(b"12345678901234567890", 1), "287082")
        seed = self.enroll()
        rid = self.store.propose("devbox", SPEC)
        self.assertEqual(rid, self.store.propose("devbox", SPEC))
        self.assertEqual(self.store.review("laptop", rid)["spec"], SPEC)
        self.assertEqual(self.store.review("laptop", rid)["expires"], self.now + 900)  # the page counts this down
        self.store = self.open_store()
        with self.assertRaises(Refused) as refused:  # the code that paired, again: wait for the next one
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual((refused.exception.status, str(refused.exception)), (403, USED_CODE))
        with self.assertRaises(Refused) as refused:
            self.store.approve("laptop", rid, "000000" if totp(seed, self.now // 30) != "000000" else "111111")
        self.assertEqual(str(refused.exception), WRONG_CODE)
        self.now += 30
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)).split("\n")[0], "Access approved")
        self.assertEqual(self.store.review("laptop", rid)["state"], "active")
        self.store.approve("laptop", rid, "000000")
        self.install.assert_called_once()
        routes = load_routes(self.routes)
        self.assertEqual(routes.api["reports"].nodes, ["devbox"])
        self.assertFalse(routes.may_read_values("devbox"))
        self.routes.write_text('[security]\nagent_nodes=[]\n')
        self.assertNotIn("reports", load_routes(self.routes).api)

    def test_join_adds_only_the_machine_and_follows_the_route_only_while_it_is_unchanged(self):
        route = ('[security]\nagent_nodes=["devbox","worker"]\n[api.motion]\norg="local"\nitem="motion-api-key"\n'
                 'upstream="https://motion.example.com"\nauth="Basic {}"\nmethods=["POST"]\npaths=["/graphql"]\n'
                 'nodes=["devbox"]\n')
        self.routes.write_text(route)
        seed = self.enroll()
        for node, spec, status in (("worker", {"join": "nope"}, 404), ("devbox", {"join": "motion"}, 409),
                                   ("laptop", {"join": "motion"}, 403),
                                   ("worker", {"join": "motion", "nodes": ["worker", "x"]}, 400)):
            with self.subTest(node=node, spec=spec), self.assertRaises(Refused) as exc:
                self.store.propose(node, spec)
            self.assertEqual(exc.exception.status, status)
        rid = self.store.propose("worker", {"join": "motion"})
        self.assertEqual(rid, self.store.propose("worker", {"join": "motion"}))
        shown = self.store.review("laptop", rid)["spec"]
        self.assertEqual((shown["join"], shown["nodes"], shown["auth"], shown["upstream"]),
                         ("motion", ["devbox"], "Basic {}", "https://motion.example.com"))
        self.now += 30
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)).split("\n")[0], "Access approved")
        self.assertTrue((self.root / "approved-routes.d" / "motion+worker.json").exists())
        self.assertEqual(self.install.call_args[0][0], "local")
        joined = load_routes(self.routes).api["motion"]
        self.assertEqual((joined.nodes, joined.upstream, joined.paths), (["devbox", "worker"], "https://motion.example.com",
                                                                         ["/graphql"]))
        with self.assertRaises(Refused):
            self.store.propose("worker", {"join": "motion"})  # already a member
        # Wider paths still apply to the joined machine; a new address or key does not.
        self.routes.write_text(route.replace('paths=["/graphql"]', 'paths=["/graphql","/files"]'))
        self.assertEqual(load_routes(self.routes).api["motion"].nodes, ["devbox", "worker"])
        self.routes.write_text(route.replace("motion.example.com", "elsewhere.example.com"))
        self.assertEqual(load_routes(self.routes).api["motion"].nodes, ["devbox"])

    def test_an_approval_limited_in_time_ends_and_can_be_asked_for_again(self):
        seed = self.enroll()
        grants = self.root / "approved-routes.d"
        rid = self.store.propose("devbox", SPEC)
        self.now += 30
        for bad in (60, "3600", True, None):
            with self.assertRaises(Refused) as exc:
                self.store.approve("laptop", rid, totp(seed, self.now // 30), bad)
            self.assertEqual(exc.exception.status, 400)
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30), 3600),
                         "Access approved\n`devbox` can use the route `reports` for 1 hour.")
        self.assertEqual([f.name for f in grants.iterdir()], ["reports.grant"])  # an older version never reads it
        end = self.now + 3600
        route = load_routes(self.routes, self.now).api["reports"]
        self.assertEqual((route.allows("devbox", end - 1), route.allows("devbox", end), route.allows("x", 0)),
                         (True, False, False))
        with self.assertRaises(Refused):  # still in force: the name is taken
            self.store.propose("devbox", SPEC)
        self.now = end
        self.assertNotIn("reports", load_routes(self.routes, self.now).api)
        again = self.store.propose("devbox", SPEC)  # the ended grant is removed
        self.assertEqual(list(grants.iterdir()), [])
        self.now += 30
        self.assertEqual(self.store.approve("laptop", again, totp(seed, self.now // 30)).split("\n")[0], "Access approved")
        self.assertEqual(load_routes(self.routes, self.now + 10 ** 9).api["reports"].until, {})

    def test_a_join_limited_in_time_ends_for_that_machine_only(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox","worker"]\n[api.motion]\norg="local"\n'
                               'item="motion-api-key"\nupstream="https://motion.example.com"\nauth="Bearer {}"\n'
                               'methods=["POST"]\npaths=["/graphql"]\nnodes=["devbox"]\n')
        seed = self.enroll()
        rid = self.store.propose("worker", {"join": "motion"})
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30), 28800)
        route = load_routes(self.routes, self.now).api["motion"]
        self.assertEqual(route.until, {"worker": self.now + 28800})
        later = self.now + 28800
        self.assertEqual((route.allows("worker", later - 1), route.allows("worker", later), route.allows("devbox", later)),
                         (True, False, True))
        self.assertEqual(load_routes(self.routes, later).api["motion"].nodes, ["devbox"])

    def test_a_failed_activation_removes_a_time_limited_grant_too(self):
        seed = self.enroll()
        rid = self.store.propose("devbox", SPEC)
        self.now += 30
        self.install.side_effect = [False, True]
        with self.assertRaises(Refused):
            self.store.approve("laptop", rid, totp(seed, self.now // 30), 86400)
        self.assertEqual(list((self.root / "approved-routes.d").iterdir()), [])
        self.assertEqual(self.store.review("laptop", rid)["state"], "failed")

    def test_a_route_limited_to_some_tools_keeps_the_limit_and_shows_it_to_a_joiner(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox","worker"]\n')
        seed = self.enroll()
        rid = self.store.propose("devbox", dict(SPEC, methods=["POST"], tools=["search", "fetch", "search"]))
        self.assertEqual(self.store.review("laptop", rid)["spec"]["tools"], ["fetch", "search"])
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        # not *.json: a version that knows no tool limit must not load the route without it
        self.assertEqual([f.name for f in (self.root / "approved-routes.d").iterdir()], ["reports.grant"])
        self.assertEqual(load_routes(self.routes, self.now + 10 ** 9).api["reports"].tools, ["fetch", "search"])
        join = self.store.propose("worker", {"join": "reports"})
        self.assertEqual(self.store.review("laptop", join)["spec"]["tools"], ["fetch", "search"])
        rid = self.store.propose("devbox", dict(SPEC, name="notes", auth="oauth"))  # a sign-in route: also 0.6 only
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertTrue((self.root / "approved-routes.d" / "notes.grant").exists())
        self.assertTrue(load_routes(self.routes, self.now).api["notes"].oauth)
        # An AWS route is kept under a suffix of its own: a version that reads *.grant but knows no
        # AWS route would refuse the file, and with it every route.
        aws = "sigv4:us-east-1/aws-mcp@arn:aws:iam::123456789012:role/agent-mcp"
        rid = self.store.propose("devbox", dict(SPEC, name="aws", auth=aws))
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30), 3600)
        self.assertEqual(sorted(f.name for f in (self.root / "approved-routes.d").glob("aws.*")), ["aws.grant2"])
        self.assertEqual(load_routes(self.routes, self.now).api["aws"].auth, aws)
        with self.assertRaises(Refused):  # the name is taken while the approval lasts
            self.store.propose("devbox", dict(SPEC, name="aws", auth=aws))
        self.now += 3600  # and free again when it ends
        self.assertNotIn("aws", load_routes(self.routes, self.now).api)
        self.store.propose("devbox", dict(SPEC, name="aws", auth=aws))
        self.assertEqual(list((self.root / "approved-routes.d").glob("aws.*")), [])
        with self.assertRaises(Refused):
            self.store.propose("devbox", dict(SPEC, name="other", tools="anything"))
        # A key in a header of its own, and a second key: a suffix that versions before 0.7 never read.
        rid = self.store.propose("devbox", dict(SPEC, name="monitor", auth_header="DD-API-KEY",
                                                also={"DD-APPLICATION-KEY": "dd-app-key"}))
        self.assertEqual(self.store.review("laptop", rid)["spec"]["also"], {"DD-APPLICATION-KEY": "dd-app-key"})
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(sorted(f.name for f in (self.root / "approved-routes.d").glob("monitor.*")), ["monitor.grant3"])
        route = load_routes(self.routes, self.now).api["monitor"]
        self.assertEqual((route.auth_header, route.auth, route.also), ("DD-API-KEY", "{}", {"DD-APPLICATION-KEY": "dd-app-key"}))
        join = self.store.propose("worker", {"join": "monitor"})  # a join is tied to both keys and their headers
        self.assertEqual(self.store.review("laptop", join)["spec"]["also"], {"DD-APPLICATION-KEY": "dd-app-key"})
        self.now += 30
        self.store.approve("laptop", join, totp(seed, self.now // 30))
        self.assertEqual(load_routes(self.routes, self.now).api["monitor"].nodes, ["devbox", "worker"])
        rid = self.store.propose("devbox", dict(SPEC, name="repos", upstream="https://api.github.com",
                                                auth="github-app:12345/678"))  # a token the broker fetches
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(sorted(f.name for f in (self.root / "approved-routes.d").glob("repos.*")), ["repos.grant3"])
        self.assertEqual(load_routes(self.routes, self.now).api["repos"].item, SPEC["item"] + "/notes")
        grant = self.root / "approved-routes.d" / "monitor+worker.json"
        self.assertEqual(json.loads(grant.read_text())["bind"]["also"], {"DD-APPLICATION-KEY": "dd-app-key"})

    def test_commands_approved_before_the_project_column_are_kept(self):
        self.store.db.close()
        old = sqlite3.connect(self.root / "old.sqlite")
        old.execute("CREATE TABLE bellhop_grant (id TEXT PRIMARY KEY, node TEXT, tool TEXT, words TEXT, "
                    "asker TEXT, until INTEGER, approver TEXT)")
        old.execute("INSERT INTO bellhop_grant VALUES('a1','bellhop','vercel','[\"logs\"]','devbox',0,'laptop')")
        old.commit()
        old.close()
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\n')
        store = Approvals(self.root / "old.sqlite", bytes(range(32)), self.routes, self.owners, self.install,
                          clock=lambda: self.now)
        self.addCleanup(store.db.close)
        self.assertEqual(store.bellhop_grants("bellhop"), [dict(id="a1", tool="vercel", words=["logs"], asker="devbox",
                                                                until=0, project=False)])

    def test_a_bellhop_command_is_approved_for_one_machine_and_fetched_by_that_bellhop(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\n')
        seed = self.enroll()
        ask = dict(bellhop="command", tool="vercel", words=["firewall", "overview"], asker="devbox",
                   why="read the firewall state")
        for who, spec, status in (
                ("devbox", ask, 403),  # an agent machine cannot speak for the bellhop
                ("bellhop", dict(ask, asker="stranger"), 403),
                ("bellhop", dict(ask, words=[]), 400), ("bellhop", dict(ask, words=["a"] * 5), 400),
                ("bellhop", dict(ask, words=["--token"]), 400), ("bellhop", dict(ask, words=["a/b"]), 400),
                ("bellhop", dict(ask, words="firewall"), 400), ("bellhop", dict(ask, tool="Vercel"), 400),
                ("bellhop", dict(ask, why=""), 400), ("bellhop", dict(ask, why="x\x1b[2J"), 400),
                ("bellhop", dict(ask, bellhop="update"), 400), ("bellhop", dict(ask, command="/bin/sh"), 400),
                ("bellhop", dict(ask, project="yes"), 400), ("bellhop", dict(ask, project=False), 400)):
            with self.subTest(spec=spec), self.assertRaises(Refused) as refused:
                self.store.propose(who, spec)
            self.assertEqual(refused.exception.status, status)
        rid = self.store.propose("bellhop", ask)
        self.assertEqual(self.store.propose("bellhop", ask), rid)  # asked twice: one proposal
        review = self.store.review("laptop", rid)
        self.assertEqual((review["node"], review["spec"], review["state"]), ("bellhop", ask, "pending"))
        self.assertEqual(self.store.bellhop_grants("bellhop"), [])  # nothing is allowed by asking
        with self.assertRaises(Refused):
            self.store.approve("laptop", rid, "000000", 3600)
        self.now += 30
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30), 3600), "Command allowed\n`devbox` can run `vercel firewall overview` on the bellhop for 1 hour.")
        self.install.assert_not_called()  # no route changes and nothing is installed
        self.assertEqual(list((self.root / "approved-routes.d").iterdir()), [])
        grant = dict(id=rid, tool="vercel", words=["firewall", "overview"], asker="devbox", until=self.now + 3600,
                     project=False)
        self.assertEqual(self.store.bellhop_grants("bellhop"), [grant])
        self.assertEqual(self.store.bellhop_grants(), [dict(grant, node="bellhop", approver="laptop")])
        # The same command with the project folder is a separate approval, said as such.
        deploy = dict(ask, words=["deploy"], why="deploy the site", project=True)
        pid = self.store.propose("bellhop", deploy)
        self.assertEqual(self.store.review("laptop", pid)["spec"], deploy)
        self.now += 30
        self.assertEqual(self.store.approve("laptop", pid, totp(seed, self.now // 30), 3600),
                         "Command allowed\n`devbox` can run `vercel deploy` in its project folder on the bellhop for 1 hour.")
        self.assertEqual(self.store.bellhop_grants("bellhop")[1],
                         dict(id=pid, tool="vercel", words=["deploy"], asker="devbox", until=self.now + 3600, project=True))
        with self.assertRaises(Refused) as refused:
            self.store.propose("bellhop", deploy)
        self.assertEqual(refused.exception.status, 409)
        plain = {k: v for k, v in deploy.items() if k != "project"}  # without the folder: a proposal of its own
        self.assertNotEqual(self.store.propose("bellhop", plain), pid)
        self.store.remove_bellhop_grant(pid)
        for who in ("devbox", "laptop", "stranger"):  # only the bellhop reads its list
            with self.assertRaises(Refused):
                self.store.bellhop_grants(who)
        with self.assertRaises(Refused) as refused:
            self.store.propose("bellhop", ask)
        self.assertEqual(refused.exception.status, 409)

        bellhop, agent, owner = Mock(), Mock(), Mock()
        bellhop.identity.return_value, agent.identity.return_value = ("bellhop", True), ("devbox", True)
        owner.identity.return_value = ("laptop", False)
        fetch = dict(op="bellhop-grants", peer="127.0.0.1")
        self.assertEqual(approval_worker.dispatch(self.store, bellhop, fetch, False), {"grants": [grant], "updates": [], "installs": []})
        for identity, msg, admin in ((agent, fetch, False), (owner, dict(op="bellhop-list"), False),
                                     (owner, dict(op="bellhop-remove", id=rid), False)):
            with self.assertRaises(Refused):
                approval_worker.dispatch(self.store, identity, msg, admin)
        self.assertEqual(len(approval_worker.dispatch(self.store, None, dict(op="bellhop-list"), True)), 1)

        self.now += 3600  # the approval ends by itself
        self.assertEqual(self.store.bellhop_grants("bellhop"), [])
        rid = self.store.propose("bellhop", ask)
        self.now += 30
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)).split(" on the bellhop ")[1], "until you remove it.")
        self.now += 10 ** 8
        self.assertEqual(self.store.bellhop_grants("bellhop")[0]["until"], 0)
        self.routes.write_text('[security]\nagent_nodes=[]\nbellhop_nodes=["bellhop"]\n')
        self.assertEqual(self.store.bellhop_grants("bellhop"), [])  # the machine is no longer an agent machine
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\n')
        for bad in ("", rid[:5], "f" * 40, None):
            with self.assertRaises(Refused):
                self.store.remove_bellhop_grant(bad)
        self.assertEqual(approval_worker.dispatch(self.store, None, dict(op="bellhop-remove", id=rid[:12]), True),
                         "Removed")
        self.assertEqual(self.store.bellhop_grants("bellhop"), [])

    def test_a_tool_update_waits_for_the_owner_and_is_fetched_once_approved(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\n')
        seed = self.enroll()
        ask = {"bellhop": "update", "tool": "vercel", "source": "npm:vercel", "from": "66.5.0", "to": "66.6.0",
               "released": "2026-11-20"}
        for who, spec, status in (
                ("devbox", ask, 403),  # only the bellhop speaks for its tools
                ("bellhop", dict(ask, source="https://evil.example/install.sh"), 400),
                ("bellhop", dict(ask, source="npm:../vercel"), 400), ("bellhop", dict(ask, source="github:x/y"), 400),
                ("bellhop", dict(ask, to="66.6.0-beta.1"), 400), ("bellhop", dict(ask, to="66.5.0"), 400),
                ("bellhop", dict(ask, to="latest"), 400), ("bellhop", dict(ask, released="soon"), 400),
                ("bellhop", dict(ask, released="2026-13-40"), 400), ("bellhop", dict(ask, command="sh -c x"), 400),
                ("bellhop", {k: v for k, v in ask.items() if k != "from"}, 400)):
            with self.subTest(spec=spec), self.assertRaises(Refused) as refused:
                self.store.propose(who, spec)
            self.assertEqual(refused.exception.status, status)
        rid = self.store.propose("bellhop", ask)
        self.assertEqual(self.store.pending("laptop"), [dict(id=rid, node="bellhop", spec=ask)])
        with self.assertRaises(Refused):
            self.store.pending("devbox")
        self.now += 86400  # no agent hands over this link, so it waits a week, not fifteen minutes
        self.assertEqual(self.store.propose("bellhop", ask), rid)  # the hourly timer asks again: one proposal
        self.assertEqual(self.store.review("laptop", rid)["spec"], ask)
        self.assertEqual(self.store.bellhop_updates("bellhop"), [])
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)),
                         "Update approved\nThe bellhop installs it within the hour. Nothing more to do.")
        self.install.assert_not_called()
        update = dict(id=rid, tool="vercel", source="npm:vercel", version="66.6.0")
        self.assertEqual((self.store.bellhop_updates("bellhop"), self.store.pending("laptop")), ([update], []))
        with self.assertRaises(Refused) as refused:
            self.store.propose("bellhop", ask)
        self.assertEqual(refused.exception.status, 409)
        with self.assertRaises(Refused):
            self.store.bellhop_updates("devbox")

        bellhop = Mock()
        bellhop.identity.return_value = ("bellhop", True)
        bellhop.device.return_value = ("bellhop", True, "nBellhop")
        owner, token = self.signed_owner(seed)
        self.assertEqual(approval_worker.dispatch(self.store, bellhop, dict(op="bellhop-grants", peer="127.0.0.1"), False),
                         {"grants": [], "updates": [update], "installs": []})
        command = dict(bellhop="command", tool="vercel", words=["logs"], asker="devbox", why="read the logs")
        rid = self.store.propose("bellhop", command)
        self.assertEqual(approval_worker.dispatch(self.store, owner, dict(op="pending", peer="127.0.0.1", session=token), False),
                         [dict(id=rid, node="bellhop", spec=command)])
        with self.assertRaises(Refused):  # not for the bellhop or an agent machine
            approval_worker.dispatch(self.store, bellhop, dict(op="pending", peer="127.0.0.1"), False)
        self.now += 901  # a command proposal still lasts fifteen minutes
        self.assertEqual(self.store.pending("laptop"), [])
        self.now += 7 * 86400  # an approved update is kept a week for the bellhop to fetch
        self.assertEqual(self.store.bellhop_updates("bellhop"), [])

    def test_a_tool_install_asked_for_by_an_agent_waits_for_the_owner_and_is_fetched_by_its_bellhop(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\n')
        seed = self.enroll()
        ask = {"bellhop": "install", "tool": "vercel", "source": "npm:vercel", "asker": "devbox",
               "why": "deploy the site", "fits": "project"}
        for who, spec, status in (
                ("devbox", ask, 403),  # the agent asks through the bellhop, never on its own
                ("bellhop", dict(ask, asker="laptop"), 403),
                ("bellhop", dict(ask, source="https://evil.example/install.sh"), 400),
                ("bellhop", dict(ask, source="npm:vercel@latest"), 400), ("bellhop", dict(ask, fits="yes"), 400),
                ("bellhop", dict(ask, tool="../x"), 400), ("bellhop", dict(ask, why="\x1b[2J"), 400),
                ("bellhop", dict(ask, command="sh -c x"), 400),
                ("bellhop", {k: v for k, v in ask.items() if k != "why"}, 400)):
            with self.subTest(who=who, spec=spec), self.assertRaises(Refused) as refused:
                self.store.propose(who, spec)
            self.assertEqual(refused.exception.status, status)
        unknown = {k: v for k, v in ask.items() if k != "fits"}  # a tool not on the known list
        self.assertTrue(self.store.propose("bellhop", dict(unknown, tool="mytool", source="npm:@acme/mytool")))
        rid = self.store.propose("bellhop", ask)
        self.now += 86400  # the owner hears of it from the user, maybe the next day
        self.assertEqual(self.store.review("laptop", rid)["spec"], ask)
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)),
                         "Install approved\nThe bellhop installs vercel within the hour. Then, at the bellhop's "
                         "console, sign it in and add [tool.vercel] to bellhop.toml so agents can call it.")
        self.install.assert_not_called()
        install = dict(id=rid, tool="vercel", source="npm:vercel")
        self.assertEqual((self.store.bellhop_installs("bellhop"), self.store.bellhop_updates("bellhop")),
                         ([install], []))  # an install is no update
        bellhop = Mock()
        bellhop.identity.return_value = ("bellhop", True)
        self.assertEqual(approval_worker.dispatch(self.store, bellhop, dict(op="bellhop-grants", peer="127.0.0.1"),
                                                  False), {"grants": [], "updates": [], "installs": [install]})
        with self.assertRaises(Refused) as refused:
            self.store.propose("bellhop", dict(ask, why="again"))
        self.assertEqual(refused.exception.status, 409)
        self.now += 7 * 86400  # kept a week for the bellhop to fetch
        self.assertEqual(self.store.bellhop_installs("bellhop"), [])

    def test_a_vaultwarden_update_is_asked_for_by_the_vault_only_and_names_two_versions(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\nvault_nodes=["vault"]\n')
        seed = self.enroll()
        ask = {"vault": "update", "from": "1.37.4", "to": "1.38.0", "released": "2026-11-20"}
        kept = {"bellhop": "update", "tool": "vaultwarden", "source": "docker:vaultwarden/server", "from": "1.37.4",
                "to": "1.38.0", "released": "2026-11-20"}
        for who, spec, status in (
                ("devbox", ask, 403), ("bellhop", ask, 403), ("laptop", ask, 403),
                ("bellhop", kept, 400),  # a bellhop cannot speak for the vault, nor the vault for a tool
                ("vault", dict(kept, tool="vercel", source="npm:vercel"), 403),
                ("vault", dict(ask, image="evil/server"), 400), ("vault", dict(ask, vault="rollback"), 400),
                ("vault", dict(ask, to="latest"), 400), ("vault", dict(ask, to="1.38.0-alpine"), 400),
                ("vault", dict(ask, to="1.37.4"), 400), ("vault", dict(ask, released="soon"), 400)):
            with self.subTest(who=who, spec=spec), self.assertRaises(Refused) as refused:
                self.store.propose(who, spec)
            self.assertEqual(refused.exception.status, status)
        rid = self.store.propose("vault", ask)
        self.assertEqual(self.store.propose("vault", ask), rid)  # the hourly timer asks again: one proposal
        self.assertEqual(self.store.pending("laptop"), [dict(id=rid, node="vault", spec=kept)])
        self.assertEqual(self.store.bellhop_updates("vault"), [])
        self.now += 60  # a code of a later step than the one that paired the device
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["vault"]\n')
        with self.assertRaises(Refused) as refused:  # the vault left vault_nodes: its request is void
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(refused.exception.status, 409)
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\nvault_nodes=["vault"]\n')
        self.assertEqual(self.store.approve("laptop", rid, totp(seed, self.now // 30)),
                         "Update approved\nThe vault installs it within the hour. Vaultwarden stops for about a "
                         "minute; nothing more to do.")
        self.install.assert_not_called()
        update = dict(id=rid, tool="vaultwarden", source="docker:vaultwarden/server", version="1.38.0")
        vault = Mock()
        vault.identity.return_value = ("vault", True)
        self.assertEqual(approval_worker.dispatch(self.store, vault, dict(op="bellhop-grants", peer="127.0.0.1"), False),
                         {"grants": [], "updates": [update], "installs": []})
        self.assertEqual(self.store.bellhop_updates("bellhop"), [])  # each machine fetches its own
        with self.assertRaises(Refused) as refused:
            self.store.propose("vault", ask)
        self.assertEqual(refused.exception.status, 409)

    def test_a_valetkey_update_names_one_commit_and_is_fetched_by_the_machine_that_asked(self):
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\nvault_nodes=["vault"]\n')
        seed = self.enroll()
        a, b, c = "a" * 40, "b" * 40, "c" * 40
        ask = {"valetkey": "update", "repo": "example/valetkey", "from": a, "to": b, "count": 2,
               "titles": ["Fix one", "Add two"]}
        for who, spec, status in (
                ("devbox", ask, 403), ("laptop", ask, 403),
                ("bellhop", dict(ask, repo="https://evil.example/x.git"), 400), ("bellhop", dict(ask, repo="../x"), 400), ("bellhop", dict(ask, repo="example/.."), 400),
                ("bellhop", dict(ask, to="main"), 400), ("bellhop", dict(ask, to=a), 400),
                ("bellhop", dict(ask, to=b[:39]), 400), ("bellhop", dict(ask, count="2"), 400),
                ("bellhop", dict(ask, titles=["x"] * 11), 400), ("bellhop", dict(ask, titles=["\x1b[2J"]), 400),
                ("bellhop", dict(ask, titles=["x" * 121]), 400), ("bellhop", dict(ask, command="sh"), 400),
                ("bellhop", dict(ask, **{"from": "old"}), 400)):
            with self.subTest(who=who, spec=spec), self.assertRaises(Refused) as refused:
                self.store.propose(who, spec)
            self.assertEqual(refused.exception.status, status)
        kept = {"code": "bellhop", "repo": "example/valetkey", "from": a, "to": b, "count": 2,
                "titles": ["Fix one", "Add two"]}
        first = self.store.propose("bellhop", ask)
        self.assertEqual(self.store.propose("bellhop", ask), first)
        rid = self.store.propose("bellhop", dict(ask, to=c, count=3))  # the branch moved on: one proposal waits
        own = self.store.propose("vault", dict(ask, **{"from": ""}, count=0, titles=[]))  # installed by hand
        console, bellhop = Mock(), Mock()
        bellhop.identity.return_value = ("bellhop", True)
        with self.assertRaises(Refused):  # the broker's own update is proposed at its console, not over the network
            approval_worker.dispatch(self.store, bellhop, dict(op="code-propose", spec=ask), False)
        broker = approval_worker.dispatch(self.store, console, dict(op="code-propose", spec=ask), True)
        self.assertEqual([(p["id"], p["node"], p["spec"]["code"], p["spec"]["to"]) for p in self.store.pending("laptop")],
                         [(broker, "-", "broker", b), (own, "vault", "vault", b), (rid, "bellhop", "bellhop", c)])
        self.assertEqual(self.store.review("laptop", rid)["spec"], dict(kept, to=c, count=3))
        # An agent machine may learn that these wait, to hand the owner the link: names and versions, no titles.
        agent = Mock()
        agent.identity.return_value = ("devbox", True)
        self.assertEqual(approval_worker.dispatch(self.store, agent, dict(op="updates", peer="127.0.0.1"), False), [
            {"id": broker, "machine": "broker", "what": "valetkey", "from": a[:7], "to": b[:7]},
            {"id": own, "machine": "vault", "what": "valetkey", "from": "", "to": b[:7]},
            {"id": rid, "machine": "bellhop", "what": "valetkey", "from": a[:7], "to": c[:7]}])
        with self.assertRaises(Refused):
            approval_worker.dispatch(self.store, bellhop, dict(op="updates", peer="127.0.0.1"), False)
        self.now += 60
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nvault_nodes=["vault"]\n')
        with self.assertRaises(Refused) as refused:  # no longer a bellhop: its request is void
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(refused.exception.status, 409)
        self.routes.write_text('[security]\nagent_nodes=["devbox"]\nbellhop_nodes=["bellhop"]\nvault_nodes=["vault"]\n')
        self.assertIn("Update approved\nThe bellhop installs it within the hour",
                      self.store.approve("laptop", rid, totp(seed, self.now // 30)))
        self.install.assert_not_called()
        update = dict(id=rid, tool="valetkey", source="git:example/valetkey", version=c)
        self.assertEqual(approval_worker.dispatch(self.store, bellhop, dict(op="bellhop-grants", peer="127.0.0.1"), False),
                         {"grants": [], "updates": [update], "installs": []})
        self.assertEqual(self.store.bellhop_updates("vault"), [])  # each machine fetches its own
        self.assertEqual(approval_worker.dispatch(self.store, console, dict(op="code-approved"), True), [])
        with self.assertRaises(Refused):
            approval_worker.dispatch(self.store, bellhop, dict(op="code-approved"), False)
        self.now += 60
        self.assertIn("The broker installs it", self.store.approve("laptop", broker, totp(seed, self.now // 30)))
        self.assertEqual(approval_worker.dispatch(self.store, console, dict(op="code-approved"), True),
                         [dict(id=broker, tool="valetkey", source="git:example/valetkey", version=b)])
        with self.assertRaises(Refused) as refused:
            self.store.propose("bellhop", dict(ask, to=c, count=3))
        self.assertEqual(refused.exception.status, 409)

    def test_an_mcp_servers_tool_list_binds_only_once_the_owner_approves_it(self):
        api = ('[security]\nagent_nodes=["devbox"]\n[api.buffer]\norg="local"\nitem="buffer-api-key"\n'
               'upstream="https://mcp.buffer.example"\nauth="Bearer {}"\nmethods=["POST"]\npaths=["/mcp"]\n'
               'nodes=["devbox"]\n')
        self.routes.write_text(api)
        seed = self.enroll()
        tools = {"list_posts": "read", "create_post": "change"}
        for org, name, listed in (("local", "nosuch", tools), ("infra", "buffer", tools), ("local", "buffer", ["x"]),
                                  ("local", "buffer", {"x": "admin"}), ("local", "buffer", {"a b": "read"}),
                                  ("local", "buffer", {f"t{i}": "read" for i in range(301)}), ("local", None, tools)):
            with self.subTest(name=name, listed=str(listed)[:30]), self.assertRaises(Refused):
                self.store.tools_seen(org, name, listed)
        rid = self.store.tools_seen("local", "buffer", tools)
        self.assertEqual(self.store.tools_seen("local", "buffer", tools), rid)  # the daily look asks once
        self.assertIsNone(self.store.tool_pin("buffer"))  # seeing a list pins nothing
        review = self.store.review("laptop", rid)
        self.assertEqual((review["node"], review["diff"]), ("-", {
            "first": True, "total": 2, "added": {"create_post": "change", "list_posts": "read"}, "removed": [],
            "changed": {}}))
        self.assertEqual(self.store.pending("laptop"), [dict(id=rid, node="-", spec={
            "mcp": "buffer", "first": True, "total": 2, "added": 2, "removed": 0, "can_change": 1})])
        self.now += 86400  # it waits on the entry page: nobody hands this link over
        self.assertIn("Tools approved\n", self.store.approve("laptop", rid, totp(seed, self.now // 30)))
        self.install.assert_not_called()  # the read service reads the list when asked: nothing restarts
        self.assertEqual(self.store.tool_pin("buffer"), tools)
        self.assertEqual([f.name for f in (self.root / "approved-routes.d").iterdir()], ["buffer.tools"])
        self.assertEqual(load_routes(self.routes, self.now).api["buffer"].nodes, ["devbox"])  # not read as a grant
        self.assertIsNone(self.store.tools_seen("local", "buffer", tools))  # unchanged: no question

        new = {"create_post": "read", "delete_post": "delete", "get_stats": "read"}
        rid2 = self.store.tools_seen("local", "buffer", new)
        self.assertEqual(self.store.review("laptop", rid2)["diff"], {
            "first": False, "total": 3, "added": {"delete_post": "delete", "get_stats": "read"},
            "removed": ["list_posts"], "changed": {"create_post": "read"}})
        self.assertEqual(self.store.pending("laptop")[0]["spec"], {
            "mcp": "buffer", "first": False, "total": 3, "added": 2, "removed": 1, "can_change": 1})
        self.assertEqual(self.store.tool_pin("buffer"), tools)  # still the approved list
        newer = dict(new, export_all="read")  # the list moves on before the owner answers
        rid3 = approval_worker.dispatch(self.store, None, dict(op="tools-seen", org="local", route="buffer",
                                                               tools=newer), False)
        with self.assertRaises(Refused):
            self.store.review("laptop", rid2)  # the older question is void
        self.assertEqual(len(self.store.pending("laptop")), 1)
        self.now += 30
        with self.assertRaises(Refused):
            self.store.approve("laptop", rid3, "000000")
        self.assertEqual(self.store.tool_pin("buffer"), tools)
        self.now += 30
        self.store.approve("laptop", rid3, totp(seed, self.now // 30))
        self.assertEqual(self.store.tool_pin("buffer"), newer)

        rid4 = self.store.tools_seen("local", "buffer", tools)
        self.routes.write_text(api.replace("mcp.buffer.example", "mcp.other.example"))
        self.now += 30
        with self.assertRaises(Refused) as refused:  # the route now points elsewhere
            self.store.approve("laptop", rid4, totp(seed, self.now // 30))
        self.assertEqual((refused.exception.status, self.store.tool_pin("buffer")), (409, newer))

    def test_the_owner_can_reject_a_request_and_it_is_not_asked_again(self):
        seed = self.enroll()
        rid = self.store.propose("devbox", SPEC)
        with self.assertRaises(Refused) as refused:  # only an approver device decides
            self.store.reject("devbox", rid)
        self.assertEqual(refused.exception.status, 403)
        owner, token = self.signed_owner(seed)
        self.assertEqual(approval_worker.dispatch(self.store, owner, dict(op="reject", peer="127.0.0.1",
                                                                          id=rid, session=token), False),
                         "Request rejected\nNothing was opened. The same request is refused until this link would have expired.")  # no code: a no opens nothing
        self.assertEqual((self.store.review("laptop", rid)["state"], self.store.pending("laptop")), ("rejected", []))
        self.install.assert_not_called()
        self.assertEqual(list((self.root / "approved-routes.d").glob("*")), [])
        for call in (lambda: self.store.approve("laptop", rid, totp(seed, self.now // 30)),
                     lambda: self.store.reject("laptop", rid)):
            with self.assertRaises(Refused) as refused:  # decided: neither a yes nor a second no
                call()
            self.assertEqual(refused.exception.status, 409)
        with self.assertRaises(Refused) as refused:  # the same request is not simply filed again
            self.store.propose("devbox", SPEC)
        self.assertEqual((refused.exception.status, str(refused.exception)), (403, "the owner rejected this request"))
        self.now += 901  # once it would have run out, it can be asked for again
        self.assertNotEqual(self.store.propose("devbox", SPEC), rid)

    def test_join_refused_when_the_route_changed_before_approval(self):
        route = ('[security]\nagent_nodes=["devbox","worker"]\n[api.motion]\norg="local"\nitem="motion-api-key"\n'
                 'upstream="https://motion.example.com"\nauth="Bearer {}"\nmethods=["POST"]\npaths=["/graphql"]\n'
                 'nodes=["devbox"]\n')
        self.routes.write_text(route)
        seed = self.enroll()
        rid = self.store.propose("worker", {"join": "motion"})
        self.routes.write_text(route.replace('item="motion-api-key"', 'item="other-api-key"'))
        self.now += 30
        with self.assertRaises(Refused) as exc:
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(exc.exception.status, 409)
        self.assertEqual(list((self.root / "approved-routes.d").iterdir()), [])
        self.install.assert_not_called()

    def test_basic_route_by_approval(self):
        seed = self.enroll()
        for bad in ("digest", "Basic {}"):
            with self.assertRaises(Refused):
                self.store.propose("devbox", dict(SPEC, auth=bad))
        rid = self.store.propose("devbox", dict(SPEC, auth="basic"))
        self.now += 30
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertEqual(load_routes(self.routes).api["reports"].auth, "Basic {}")

    def test_failed_activation_and_restart_recovery(self):
        seed = self.enroll()
        rid = self.store.propose("devbox", SPEC)
        self.now += 30
        self.install.side_effect = [False, False, True]
        with self.assertRaises(Refused):
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.assertNotIn("reports", load_routes(self.routes).api)
        self.assertEqual(self.store.review("laptop", rid)["state"], "recovery")
        self.store = self.open_store()
        self.store.recover()
        self.assertEqual(self.store.review("laptop", rid)["state"], "failed")

    def test_the_next_approval_puts_back_what_an_earlier_one_left_halfway(self):
        seed = self.enroll()
        rid = self.store.propose("devbox", SPEC)
        self.now += 30
        self.install.side_effect = [False, False]  # activation and putting back both fail
        with self.assertRaises(Refused):
            self.store.approve("laptop", rid, totp(seed, self.now // 30))
        other = self.store.propose("devbox", dict(SPEC, name="other"))
        self.now += 30
        self.install.side_effect = [False]  # still cannot put back: refused, nothing new installed
        with self.assertRaises(Refused) as exc:
            self.store.approve("laptop", other, totp(seed, self.now // 30))
        self.assertEqual(exc.exception.status, 503)
        self.assertIn("valetkey-broker check local", str(exc.exception))
        self.assertEqual(self.store.review("laptop", other)["state"], "pending")
        self.now += 30
        self.install.side_effect = [True, True]  # put back, then the new route
        self.store.approve("laptop", other, totp(seed, self.now // 30))
        self.assertEqual(self.store.review("laptop", rid)["state"], "failed")
        self.assertEqual(self.store.review("laptop", other)["state"], "active")
        self.assertIn("other", load_routes(self.routes).api)

    def test_refresh_rate_expiry_and_policy(self):
        seed = self.enroll()
        old = self.store.open_pairing("laptop")
        new = self.store.open_pairing("laptop")
        with self.assertRaises(Refused):
            self.store.pair("laptop", old)
        for _ in range(5):
            with self.assertRaises(Refused):
                self.store.pair("laptop", new, "invalid")
        self.store = self.open_store()
        with self.assertRaises(Refused) as exc:
            self.store.pair("laptop", new, "invalid")
        self.assertEqual(exc.exception.status, 429)
        self.now += 600
        with self.assertRaises(Refused):
            self.store.pair("laptop", new)
        rid = self.store.propose("devbox", SPEC)
        self.store.approve("laptop", rid, totp(seed, self.now // 30))
        self.now += 900
        with self.assertRaises(Refused):
            self.store.review("laptop", rid)

    def test_agent_and_owner_roles(self):
        identity = Mock()
        identity.identity.return_value = ("laptop", True)
        rid = self.store.open_pairing("laptop")
        for msg in (dict(op="open-pair", owner="laptop"), dict(op="pair-view", peer="127.0.0.1", id=rid)):
            with self.assertRaises(Refused):
                approval_worker.dispatch(self.store, identity, msg, False)
        for node, spec in (("laptop", SPEC), ("devbox", dict(SPEC, nodes=["tablet"])),
                           ("devbox", dict(SPEC, name="value")), ("devbox", dict(SPEC, paths=["/"]))):
            with self.subTest(node=node, spec=spec), self.assertRaises(Refused):
                self.store.propose(node, spec)
