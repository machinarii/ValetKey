"""valetkey-vault update and rollback against a temporary folder. docker and curl are stubs: the
"container" is a file naming its image, a start appends to the data, and a version listed in
`broken` never answers. Nothing here needs root, Docker or a network.
"""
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
  *api.github.com*) cat "$FAKE/latest" ;;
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
        for name, text in (("docker", DOCKER), ("curl", CURL)):
            (self.fake / "bin" / name).write_text(text)
            (self.fake / "bin" / name).chmod(0o755)
        self.env = {"PATH": f"{self.fake}/bin:{os.environ['PATH']}", "FAKE": str(self.fake),
                    "VALETKEY_VAULT_DIR": str(self.dir), "VAULT_START_WAIT": "1"}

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
