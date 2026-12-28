"""All fixtures generated in the isolated test runner."""
import datetime
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import Mock, patch

from broker.brokerlib import approval_rpc, material, requests_store
from broker.tests import test_broker_entry as entry


class MaterialTests(unittest.TestCase):
    setUp = entry.BrokerEntryTest.setUp
    for helper in ("path", "write", "bw_state", "read_bw", "start", "req", "items_named", "page_token"):
        locals()[helper] = getattr(entry.BrokerEntryTest, helper)

    def request(self, kind, name="lab"):
        status, _, raw = self.req("/v1/requests/material", "POST",
                                  dict(kind=kind, name=name, field="notes", org="local"))
        self.assertEqual(status, 201)
        return json.loads(raw)["id"]

    def submit(self, rid, **fields):
        return self.req(f"/v1/requests/{rid}/value", "POST", fields, peer=entry.OWNER_IP)[0]

    def pair(self):
        cli = runpy.run_path("client/ssh")
        return cli["new_identity"](self.tmp.name)

    def certificate(self, label="test"):
        key = self.path(label + ".pem")
        cert = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                               "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-days", "14",
                               "-subj", "/CN=example.invalid", "-config", "/dev/null",
                               "-addext", "basicConstraints=critical,CA:TRUE"],
                              capture_output=True, check=True).stdout.decode()
        return cert, Path(key).read_text()

    def test_ssh_pair_validation_and_public_confirmation(self):
        self.start()
        rid = self.request("ssh-key")
        key, pub = self.pair()
        self.assertEqual(self.submit(rid, value=key, public="invalid"), 400)
        self.assertEqual(self.submit(rid, value=key + key), 400)
        self.assertEqual(self.submit(rid, value=key, public=pub), 200)
        page = self.req("/access/" + rid, peer=entry.OWNER_IP)[2]
        self.assertTrue(pub.encode() in page)
        self.assertFalse(b"BEGIN OPENSSH" in page)
        self.assertNotIn(pub.encode(), self.req("/v1/requests/" + rid)[2])
        self.assertNotIn("PRIVATE KEY", Path(self.path("requests.json")).read_text())

    def test_certificate_bundle_rollback_mismatch_expiry_and_renewal(self):
        self.start()
        rid = self.request("certificate-bundle")
        leaf, key = self.certificate()
        other, wrong = self.certificate("other")
        self.assertNotEqual(self.submit(rid, value=leaf, private=wrong), 200)
        self.assertNotEqual(self.submit(rid, value=leaf, private=key, chain=other), 200)
        self.assertFalse(self.items_named("lab"))
        original = entry.broker_entry.Bw.create_item
        def fail_second(bw, name, *args):
            if name == "lab-key":
                raise OSError
            return original(bw, name, *args)
        with patch.object(entry.broker_entry.Bw, "create_item", fail_second):
            self.assertEqual(self.submit(rid, value=leaf, private=key), 503)
        self.assertFalse(self.items_named("lab"))
        self.assertEqual(self.submit(rid, value=leaf, private=key), 200)
        self.assertEqual(len(self.items_named("lab-key")), 1)
        expiry = self.items_named("lab")[0]["fields"][0]["value"]
        vault = {"local": (["lab"], {"lab": expiry})}
        self.assertEqual(len(list(requests_store.renewals(vault, datetime.date.today(), set()))), 1)

    def test_valid_chain_and_stored_key(self):
        ca, _ = self.certificate("issuer")
        Path(self.path("issuer.crt")).write_text(ca)
        def command(*args):
            return subprocess.run(["openssl", *args], cwd=self.tmp.name, capture_output=True,
                                  check=True).stdout.decode()
        command("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", "leaf.pem", "-out", "leaf.csr", "-config", "/dev/null", "-subj", "/CN=leaf.invalid")
        leaf = command("x509", "-req", "-in", "leaf.csr", "-CA", "issuer.crt", "-CAkey", "issuer.pem",
                       "-set_serial", "2", "-days", "30")
        self.bw_state([entry.item("old", "lab-key", "org-local", ["c-local"],
                                  notes=Path(self.path("leaf.pem")).read_text())])
        self.start(local_names=["lab-key"])
        rid = self.request("certificate-bundle")
        self.assertEqual(self.submit(rid, value=leaf, chain=ca), 200)
        self.assertEqual(self.items_named("lab-key")[0]["id"], "old")
        self.assertEqual(self.items_named("lab")[0]["notes"].count("BEGIN CERTIFICATE"), 2)
        self.assertEqual(self.items_named("lab")[0]["fields"][0]["value"], material.certificate(ca, "")[1])

    def test_only_missing_part(self):
        leaf, key = self.certificate()
        self.bw_state([entry.item("old", "lab", "org-local", ["c-local"], notes=leaf)])
        self.start(local_names=["lab"])
        rid = self.request("certificate-bundle")
        r = self.srv.ctx["store"].get(rid)
        self.assertEqual(r.flags["missing"], ["private"])
        form = entry.broker_entry.credential_fields(r, "field")
        self.assertNotIn('name="value"', form)
        self.assertIn('name="private"', form)
        self.assertEqual(self.submit(rid, private=key), 200)
        self.assertEqual(self.items_named("lab")[0]["id"], "old")
        self.assertIn("lab", self.srv.ctx["entry"].vault("local")[1])

    def test_trusted_client_checks_first_and_only_prints_public_half(self):
        generate = runpy.run_path("client/ssh")["generate"]
        api = Mock(side_effect=[{"ready": False}, {"ready": True}, {"stored": True}])
        identity = Mock(return_value=("synthetic-private", "synthetic-public"))
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            temp = Mock()
            temp.return_value.__enter__ = Mock(return_value=tmp)
            temp.return_value.__exit__ = Mock(return_value=False)
            with (patch.dict(generate.__globals__, broker_origin=lambda: "https://test.invalid",
                            binding=lambda alias, target: ("fingerprint", "pin"), job_call=api,
                            new_identity=identity), patch.object(Path, "read_text", return_value="tmpfs /dev/shm tmpfs"),
                    patch("tempfile.TemporaryDirectory", temp), patch("builtins.print") as output):
                target = ("addr", "22", "user", "local/identity", "key")
                with self.assertRaises(ValueError):
                    generate("lab", target, "r_aaaaaaaaaa")
                identity.assert_not_called()
                generate("lab", target, "r_aaaaaaaaaa")
                self.assertNotIn("value", api.call_args_list[1].kwargs)
                self.assertEqual(api.call_args.kwargs["value"], "synthetic-private")
                self.assertNotIn("synthetic-private", str(output.call_args_list))
                output.assert_called_with("synthetic-public")

    def test_terminal_prompts_only_for_missing_fields(self):
        cli = runpy.run_path("client/vault-entry")["enter"]
        req = dict(id="r_fixture", field="notes", flags=dict(kind="certificate-bundle", missing=["private"]))
        submitted = []
        def api(method, path, fields):
            submitted.append(list(fields))
            return 200, "stored"
        with patch.dict(cli.__globals__, owner_view=lambda r:r, describe=lambda r:"test", call=api,
                        read_value=lambda field:"fixture"), patch("builtins.print"):
            self.assertEqual(cli("r_fixture", req), 0)
        self.assertEqual(submitted, [["private"]])

    def test_json_and_generation_gate(self):
        self.start()
        rid = self.request("json")
        self.assertEqual(self.submit(rid, value="{"), 400)
        self.assertEqual(self.submit(rid, value='{"synthetic":true}'), 200)
        self.assertEqual(self.req("/generate", "POST", peer=entry.OWNER_IP,
                                  form=dict(id=rid, token=self.srv.ctx["page_token"]))[0], 409)

    def test_generation_only_for_authorized_worker_and_once(self):
        self.start()
        ctx = self.srv.ctx
        ctx["ssh_workers"].add("devbox")
        ctx["approval_front"] = b"test-front"
        ctx["approval_rpc"] = Mock(return_value=(200, {"verified": True}))
        _, req = ctx["entry"].if_missing("identity", "local", None, "notes", "lab", "builder", "ssh-key",
                                         dict(worker="devbox", alias="lab", binding="bound"))
        key, public = self.pair()
        def send(check=False):
            fields = {} if check else {"value": key, "public": public}
            return self.req("/v1/jobs", "POST", dict(action="ssh-generate", target="lab", id=req.id,
                            fingerprint="pin", route="local/identity", **fields),
                            headers={approval_rpc.HEADER: approval_rpc.proof(b"test-front", "POST", "/v1/jobs",
                                                                           entry.AGENT_IP)})[0]
        self.assertEqual(send(), 403)
        form = dict(id=req.id, token=self.page_token())
        self.assertEqual(self.req("/generate", "POST", form=form)[0], 403)
        self.assertEqual(self.req("/generate", "POST", peer=entry.OWNER_IP, form=form)[0], 303)
        ctx["entry"].generation[req.id] = 0
        self.assertEqual(send(check=True), 403)
        self.assertEqual(self.req("/generate", "POST", peer=entry.OWNER_IP, form=form)[0], 303)
        self.local.names = ["identity"]
        self.assertEqual(send(check=True), 409)
        self.local.names = []
        self.assertEqual(send(check=True), 200)
        self.assertEqual(send(), 200)
        self.assertNotIn("value", ctx["approval_rpc"].call_args.args[0]["body"])
        self.assertEqual(send(), 403)
