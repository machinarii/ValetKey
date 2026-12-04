"""valetkey-vault update, rollback and approval against a temporary folder. docker, curl and
systemctl are stubs: the "container" is a file naming its image, a start appends to the data, a
version listed in `broken` never answers, and the "broker" is two files (what it approved, how
it answers a proposal). Nothing here needs root, Docker or a network.
"""
import datetime
import io
import tarfile
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TOOL = ROOT / "deploy/vaultwarden/valetkey-vault.sh"
LOGIN = ROOT / "broker/bin/valetkey-broker-login"
DOCKER = r'''#!/bin/bash
echo "$*" >> "$FAKE/docker.log"
case "$1 $2" in
  "inspect -f") cat "$FAKE/running" ;;
  "pull -q") [ "$3" != vaultwarden/server:9.9.9 ] ;;  # 9.9.9 was never released
  "compose up") sed -n 's/^ *image: *//p' compose.yaml > "$FAKE/running"; echo "started $(cat "$FAKE/running")" >> data/db ;;
esac
'''
CURL = r'''#!/bin/bash
case "$*" in
  *codeload.github.com*) echo "$*" >> "$FAKE/fetched"; cat "$FAKE/tarball" ;;
  */compare/*) cat "$FAKE/compare" ;;
  */commits/*) cat "$FAKE/head" ;;
  *api.github.com*) cat "$FAKE/latest" ;;
  *bellhop-grants*) cat "$FAKE/approved" ;;
  *route-requests*) { echo "$*"; cat; } >> "$FAKE/proposed"; cat "$FAKE/answer" ;;
  *) if grep -qxF "$(cat "$FAKE/running")" "$FAKE/broken" 2>/dev/null; then printf 000; else printf 200; fi ;;
esac
'''


class VaultUpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "vault"
        self.fake = Path(tmp.name) / "fake"
        (self.dir / "data").mkdir(parents=True)
        (self.fake / "bin").mkdir(parents=True)
        (self.dir / "data/db").write_text("items of 1.37.4\n")
        (self.dir / "compose.yaml").write_text("services:\n  vaultwarden:\n    image: vaultwarden/server:1.37.4\n")
        (self.fake / "running").write_text("vaultwarden/server:1.37.4\n")
        (self.fake / "latest").write_text('{\n  "tag_name": "1.38.0",\n  "name": "x"\n}\n')
        (self.fake / "approved").write_text('{"grants": [], "updates": []}')
        (self.fake / "answer").write_text("201")
        (self.fake / "units").mkdir()
        for name, text in (("docker", DOCKER), ("curl", CURL),
                           ("systemctl", '#!/bin/bash\necho "$*" >> "$FAKE/systemctl.log"\n')):
            (self.fake / "bin" / name).write_text(text)
            (self.fake / "bin" / name).chmod(0o755)
        self.env = {"PATH": f"{self.fake}/bin:{os.environ['PATH']}", "FAKE": str(self.fake),
                    "VALETKEY_VAULT_DIR": str(self.dir), "VAULT_START_WAIT": "1",
                    "VALETKEY_VAULT_UNITS": str(self.fake / "units")}

    def run_tool(self, *args, stdin="y\n"):
        return subprocess.run(["bash", str(TOOL), *args], env=self.env, input=stdin, capture_output=True,
                              text=True, timeout=60)

    def image(self):
        return (self.dir / "compose.yaml").read_text().split("image: ")[1].strip()

    def db(self):
        return (self.dir / "data/db").read_text()

    def log(self):
        log = self.fake / "docker.log"
        return log.read_text() if log.exists() else ""

    def test_update_keeps_the_data_and_starts_the_newest_release(self):
        r = self.run_tool("update")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Running:   1.37.4\nAvailable: 1.38.0\n", r.stdout)
        self.assertEqual(self.image(), "vaultwarden/server:1.38.0")
        self.assertEqual((self.dir / "before-update/data/db").read_text(), "items of 1.37.4\n")
        self.assertEqual((self.dir / "before-update/VERSION").read_text(), "1.37.4\n")
        self.assertEqual(oct((self.dir / "before-update").stat().st_mode)[-3:], "700")
        log = self.log()  # the image is fetched before anything stops
        self.assertLess(log.index("pull -q vaultwarden/server:1.38.0"), log.index("compose stop"))
        self.assertIn("already on 1.38.0", self.run_tool("update").stdout)

    def test_nothing_changes_without_a_y(self):
        for args, stdin in ((("update",), "n\n"), (("update",), ""), (("update", "--dry-run"), "y\n"),
                            (("update", "-n", "1.38.2"), "y\n")):
            with self.subTest(args=args, stdin=stdin):
                r = self.run_tool(*args, stdin=stdin)
                self.assertEqual(self.image(), "vaultwarden/server:1.37.4")
                self.assertNotIn("pull", self.log())
                self.assertFalse((self.dir / "before-update").exists())
                self.assertIn("Nothing", r.stdout)

    def test_a_version_that_does_not_exist_or_is_not_one_stops_before_anything_is_touched(self):
        for want, why in (("9.9.9", "could not fetch"), ("1.2.0", "older than 1.37.4"),
                          ("NEW_VERSION", "not a version number"), ("1.38.0;id", "not a version number")):
            with self.subTest(want):
                r = self.run_tool("update", want)
                self.assertEqual(r.returncode, 1)
                self.assertIn(why, r.stderr)
                self.assertEqual(self.image(), "vaultwarden/server:1.37.4")
                self.assertNotIn("compose stop", self.log())
                self.assertEqual(self.db(), "items of 1.37.4\n")
        (self.fake / "latest").write_text('{"tag_name": "$(id)"}\n')  # what GitHub says is checked the same way
        self.assertIn("not a version number", self.run_tool("update").stderr)
        (self.fake / "latest").write_text("")
        self.assertIn("could not ask GitHub", self.run_tool("update").stderr)

    def test_a_new_version_that_does_not_answer_is_put_back_with_the_old_data(self):
        (self.fake / "broken").write_text("vaultwarden/server:1.38.0\n")
        r = self.run_tool("update")
        self.assertEqual(r.returncode, 1)
        self.assertIn("1.38.0 not installed; 1.37.4 is running again with its data", r.stderr)
        self.assertEqual(self.image(), "vaultwarden/server:1.37.4")
        self.assertEqual(self.db(), "items of 1.37.4\nstarted vaultwarden/server:1.37.4\n")  # not what 1.38.0 wrote
        self.assertIn("started vaultwarden/server:1.38.0", (self.dir / "data.replaced/db").read_text())

    def test_rollback_puts_the_previous_version_and_data_back_after_asking(self):
        self.assertIn("no copy from an earlier update", self.run_tool("rollback").stderr)
        self.assertEqual(self.run_tool("update").returncode, 0)
        with open(self.dir / "data/db", "a") as f:
            f.write("an item saved on 1.38.0\n")
        r = self.run_tool("rollback", stdin="n\n")
        self.assertEqual((r.returncode, self.image()), (1, "vaultwarden/server:1.38.0"))
        self.assertIn("since then is lost", r.stdout)
        r = self.run_tool("rollback")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.image(), "vaultwarden/server:1.37.4")
        self.assertNotIn("1.38.0", self.db())
        self.assertIn("an item saved on 1.38.0", (self.dir / "data.replaced/db").read_text())

    def test_a_placeholder_left_in_compose_yaml_does_not_hide_the_running_version(self):
        compose = self.dir / "compose.yaml"
        compose.write_text(compose.read_text().replace("1.37.4", "NEW_VERSION"))
        r = self.run_tool("update", "1.37.4")  # the version that already runs: only the file is corrected
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.image(), "vaultwarden/server:1.37.4")
        compose.write_text(compose.read_text().replace("1.37.4", "NEW_VERSION"))
        self.assertEqual(self.run_tool("update").returncode, 0)
        self.assertEqual(self.image(), "vaultwarden/server:1.38.0")

    def test_usage(self):
        self.assertEqual(self.run_tool().returncode, 2)
        self.assertEqual(self.run_tool("update", "--yes").returncode, 2)  # there is no --yes
        self.assertIn("valetkey-vault update [VERSION]", self.run_tool("--help").stdout)
        self.assertTrue(self.run_tool("--help").stdout.rstrip().endswith("the next update replaces it."))

    BROKER = "https://valetkey-broker.example.ts.net"

    def release(self, version, days_out):
        out = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_out, hours=1)
        (self.fake / "latest").write_text(json.dumps({"tag_name": version, "published_at": out.strftime("%Y-%m-%dT%H:%M:%SZ")}))
        return out.date().isoformat()

    def code(self, *words):
        return self.run_tool("web-update", *words)

    def test_the_vaults_own_files_come_from_a_commit_it_proposed_and_the_owner_approved(self):
        a, b, c, d = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
        repo = "https://github.com/example/valetkey.git"
        (self.dir / "valetkey-vault.sh").write_text("#!/bin/bash\n# old\n")
        (self.dir / "client").mkdir()
        (self.dir / "client/broker").write_text("old\n")
        files = {"deploy/vaultwarden/valetkey-vault.sh": TOOL.read_text() + "# new\n",
                 "deploy/vaultwarden/vaultwarden-setup.sh": "#!/bin/bash\n", "client/broker": "new\n",
                 "client/install-version-tools": '#!/bin/bash\necho ran > "$FAKE/tools-ran"\n',
                 "install.sh": "exit 1\n", "README.md": "not for the vault\n"}
        with tarfile.open(self.fake / "tarball", "w:gz") as tar:
            for name, text in files.items():
                info = tarfile.TarInfo("valetkey-" + b + "/" + name)
                info.size = len(text.encode())
                tar.addfile(info, io.BytesIO(text.encode()))
        for bad in ("https://evil.example/x.git", "https://github.com/example/valetkey", "https://github.com/../x.git"):
            self.assertNotEqual(self.code(bad).returncode, 0, bad)
        self.assertIn("turn on approval first", self.code(repo).stderr)
        (self.dir / "approval-broker").write_text(self.BROKER + "\n")

        def sent():
            text = (self.fake / "proposed").read_text()
            return json.loads(text[text.rindex('{"'):])
        (self.fake / "head").write_text(json.dumps({"sha": a}))
        r = self.code(repo)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sent(), {"valetkey": "update", "repo": "example/valetkey", "from": "", "to": a, "count": 0,
                                  "titles": []})  # what runs here is not known yet: nothing to compare with
        (self.fake / "head").write_text(json.dumps({"sha": b}))
        self.release("1.37.4", 30)
        # Approved, but not proposed by this machine, or for another repository: ignored.
        self.approve((c, {"tool": "valetkey", "source": "git:example/valetkey"}),
                     (b, {"tool": "valetkey", "source": "git:evil/valetkey"}), (b, {}))
        r = self.run_tool("approval", "run")  # the hourly pass does Vaultwarden and these files
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sent()["to"], b)
        self.assertFalse((self.fake / "fetched").exists())
        self.assertNotIn("pull", self.log())  # nor does an approval for ValetKey touch Vaultwarden
        self.approve((b, {"id": "e" * 40, "tool": "valetkey", "source": "git:example/valetkey"}))
        r = self.run_tool("approval", "run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"ValetKey {b[:7]} installed on the vault", r.stdout)
        self.assertIn(f"codeload.github.com/example/valetkey/tar.gz/{b}", (self.fake / "fetched").read_text())
        self.assertTrue((self.dir / "valetkey-vault.sh").read_text().endswith("# new\n"))
        self.assertEqual(((self.dir / "client/broker").read_text(), (self.dir / "COMMIT").read_text()), ("new\n", b + "\n"))
        self.assertEqual((self.dir / "code-before/valetkey-vault.sh").read_text(), "#!/bin/bash\n# old\n")
        self.assertEqual((self.dir / "code-before/client/broker").read_text(), "old\n")
        self.assertTrue((self.fake / "tools-ran").exists())
        self.assertFalse((self.dir / "README.md").exists() or (self.dir / "install.sh").exists())
        (self.fake / "fetched").unlink()
        self.approve((a, {"id": "f" * 40, "tool": "valetkey", "source": "git:example/valetkey"}))  # never back to an earlier one
        (self.fake / "head").write_text(json.dumps({"sha": d}))
        compare = {"status": "ahead", "total_commits": 12, "files": [{"filename": "README.md"}],
                   "commits": [{"commit": {"message": f"Title {n} \u2019\x1b[2J\n\nbody"}} for n in range(12)]}
        (self.fake / "compare").write_text(json.dumps(compare))
        r = self.run_tool("approval", "run")
        self.assertIn("change nothing on the vault", r.stdout)
        self.assertEqual((sent()["to"], (self.fake / "fetched").exists()), (b, False))
        compare["files"].append({"filename": "deploy/vaultwarden/valetkey-vault.sh"})
        (self.fake / "compare").write_text(json.dumps(compare))
        r = self.run_tool("approval", "run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sent(), {"valetkey": "update", "repo": "example/valetkey", "from": b, "to": d, "count": 12,
                                  "titles": [f"Title {n} [2J" for n in range(11, 1, -1)]})
        (self.fake / "compare").write_text(json.dumps(dict(compare, status="diverged")))
        r = self.run_tool("approval", "run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not continue the installed commit", r.stderr)
        self.assertEqual(self.code("off").returncode, 0)
        self.assertEqual(self.run_tool("approval", "run").returncode, 0)

    def approve(self, *updates):
        (self.fake / "approved").write_text(json.dumps({"grants": [], "updates": [
            {"id": f"{n:040x}", "tool": "vaultwarden", "source": "docker:vaultwarden/server", "version": v, **more}
            for n, (v, more) in enumerate(updates, 1)]}))

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_web_approval_proposes_a_release_that_has_been_out_and_installs_only_what_was_approved(self):
        self.assertIn("web approval is off", self.run_tool("approval", "run").stderr)
        for bad in ("http://valetkey-broker.example.ts.net", "https://broker.example.ts.net/x?y", "https://a b"):
            self.assertNotEqual(self.run_tool("approval", bad).returncode, 0, bad)
        self.assertFalse((self.dir / "approval-broker").exists())
        self.release("1.38.0", 1)  # out since yesterday: not proposed yet
        r = self.run_tool("approval", self.BROKER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("proposed once it has been out 3 days", r.stdout)
        self.assertIn("ExecStart=" + str(TOOL) + " approval run",
                      (self.fake / "units/valetkey-vault-approval.service").read_text())
        self.assertIn("enable --now valetkey-vault-approval.timer", (self.fake / "systemctl.log").read_text())
        self.assertFalse((self.fake / "proposed").exists())
        out = self.release("1.38.0", 3)
        r = self.run_tool("approval", "run", stdin="")  # the timer has no one to answer
        self.assertIn(f"1.38.0 proposed: approve it at {self.BROKER}/entry", r.stdout)
        sent = (self.fake / "proposed").read_text()
        self.assertIn(f'{{"vault":"update","from":"1.37.4","to":"1.38.0","released":"{out}"}}', sent)
        self.assertIn(self.BROKER + "/entry/v1/route-requests", sent)
        self.assertEqual(self.image(), "vaultwarden/server:1.37.4")  # a proposal installs nothing
        self.assertNotIn("pull", self.log())
        (self.fake / "answer").write_text("403")
        self.assertIn("not proposed: you rejected it", self.run_tool("approval", "run").stdout)
        (self.fake / "answer").write_text("500")
        self.assertEqual(self.run_tool("approval", "run").returncode, 1)

        # What the broker hands back is checked here again: only a newer plain version of Vaultwarden counts.
        self.approve(("1.2.0", {}), ("1.39.0;id", {}), ("1.39.0", {"tool": "vercel"}),
                     ("1.39.0", {"source": "docker:evil/server"}), ("1.39.0", {"id": "../x"}))
        r = self.run_tool("approval", "run")
        self.assertEqual((self.image(), self.log().count("pull")), ("vaultwarden/server:1.37.4", 0), r.stdout)
        self.approve(("1.38.0", {"id": "a" * 40}))
        (self.fake / "answer").write_text("409")
        r = self.run_tool("approval", "run", stdin="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Approved on the broker's page: 1.37.4 -> 1.38.0", r.stdout)
        self.assertEqual(self.image(), "vaultwarden/server:1.38.0")
        self.assertEqual((self.dir / "before-update/data/db").read_text(), "items of 1.37.4\n")
        self.assertIn("1.38.0 is the newest release", r.stdout)
        self.assertEqual(self.run_tool("approval", "run").returncode, 0)
        self.assertEqual(self.log().count("compose stop"), 1)  # an approval is used once

        self.assertEqual(self.run_tool("approval", "off").returncode, 0)
        self.assertEqual(list((self.fake / "units").iterdir()), [])
        self.assertIn("web approval is off", self.run_tool("approval", "run").stderr)

    @unittest.skipUnless(shutil.which("jq"), "jq not installed")
    def test_an_approved_version_that_does_not_answer_is_put_back_and_not_tried_again(self):
        (self.dir / "approval-broker").write_text(self.BROKER + "\n")
        (self.fake / "broken").write_text("vaultwarden/server:1.38.0\n")
        self.approve(("1.38.0", {}))
        r = self.run_tool("approval", "run")
        self.assertEqual(r.returncode, 1)
        self.assertIn("1.38.0 not installed; 1.37.4 is running again with its data", r.stderr)
        self.release("1.37.4", 30)
        r = self.run_tool("approval", "run")  # the next hour: the same approval does not stop the vault again
        self.assertEqual((r.returncode, self.log().count("compose stop")), (0, 2), r.stderr)  # 2: the update and its undo
        (self.fake / "approved").write_text("<html>sign in</html>")
        self.assertIn("could not ask the broker", self.run_tool("approval", "run").stderr)


@unittest.skipUnless(shutil.which("jq"), "jq not installed")
class VaultAddressTests(unittest.TestCase):
    """The broker's default for the vault's address, when vault.env names none."""
    def address(self, *peers):
        script = LOGIN.read_text()
        block = script[script.index('if [ -z "${VAULT_URL:-}" ]; then'):]
        block = block[:block.index("\nfi\n") + 4]
        status = {"MagicDNSSuffix": "example.ts.net", "Peer": {str(i): {"DNSName": f"{p}.example.ts.net."}
                                                               for i, p in enumerate(peers)}}
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "tailscale").write_text("#!/bin/sh\ncat <<'EOF'\n" + json.dumps(status) + "\nEOF\n")
            Path(tmp, "tailscale").chmod(0o755)
            r = subprocess.run(["bash", "-euc", block + 'echo "$VAULT_URL"'], capture_output=True, text=True,
                               env={"PATH": f"{tmp}:{os.environ['PATH']}"}, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_the_new_name_is_the_default_and_a_vault_under_the_old_name_is_still_found(self):
        self.assertEqual(self.address("valetkey-vault", "laptop"), "https://valetkey-vault.example.ts.net")
        self.assertEqual(self.address("laptop"), "https://valetkey-vault.example.ts.net")  # not joined yet
        self.assertEqual(self.address("vault", "laptop"), "https://vault.example.ts.net")  # an earlier installation
        self.assertEqual(self.address("vault", "valetkey-vault"), "https://valetkey-vault.example.ts.net")
        self.assertEqual(self.address("myvault", "vault-2"), "https://valetkey-vault.example.ts.net")  # whole names only


if __name__ == "__main__":
    unittest.main()
