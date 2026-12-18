"""valetkey-broker-update install against a synthetic repository under a temporary root.

The fixture repository carries the real brokerlib (for the config check) and a stub install.sh
that copies its own payload into the fake libexec and decides which ports "listen" afterwards.
ss, systemctl and valetkey-broker-routes are stubs; nothing here needs root, systemd or a network.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TOOL = ROOT / "broker/bin/valetkey-broker-update"
ENTRY = 'owner_nodes = ["laptop"]\ntailnet_name = "broker.test.ts.net"\n'
INSTALL_SH = """#!/bin/bash
# Stub of install.sh broker: put this commit's payload in place, then set the listening ports.
here=$(cd "$(dirname "$0")" && pwd)
cp "$here/payload" "$BROKER_UPDATE_ROOT/usr/local/libexec/valetkey-broker/payload"
[ ! -f "$here/extra" ] || cp "$here/extra" "$BROKER_UPDATE_ROOT/usr/local/libexec/valetkey-broker/extra"
cp "$here/ports" "$FAKE_PORTS"
"""
BELLHOP_INSTALL_SH = """#!/bin/bash
# Stub of bellhop/install-bellhop.sh: this commit's payload, command and a unit in place, then its
# ports and its exit status.
here=$(cd "$(dirname "$0")/.." && pwd)
cp "$here/payload" "$BROKER_UPDATE_ROOT/usr/local/libexec/valetkey-broker/payload"
echo new > "$BROKER_UPDATE_ROOT/usr/local/sbin/valetkey-bellhop"
echo new > "$BROKER_UPDATE_ROOT/etc/systemd/system/bellhop-added.service"
cp "$here/ports" "$FAKE_PORTS"
exit "$(cat "$here/status" 2>/dev/null || echo 0)"
"""


def sh(*cmd, cwd=None, env=None, stdin=""):
    return subprocess.run(cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, timeout=120)


@unittest.skipUnless(shutil.which("git"), "git not installed")
class BrokerUpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "root"
        self.libexec = self.root / "usr/local/libexec/valetkey-broker"
        self.sbin = self.root / "usr/local/sbin"
        self.ports = self.tmp / "ports"
        for d in (self.libexec, self.sbin, self.root / "etc/valetkey-broker", self.root / "etc/systemd/system",
                  self.tmp / "bin"):
            d.mkdir(parents=True)
        (self.root / "etc/valetkey-broker/routes.toml").write_text("")
        (self.root / "etc/valetkey-broker/entry.toml").write_text(ENTRY)
        (self.libexec / "payload").write_text("old\n")
        (self.libexec / "CONFIG_EPOCH").write_text("1\n")
        self.ports.write_text("8441 8442 8443 443\n")
        self.stub("bin/ss", 'for p in $(cat "$FAKE_PORTS"); do echo "LISTEN 0 128 127.0.0.1:$p 0.0.0.0:*"; done')
        self.stub("bin/systemctl", "exit 0")
        self.stub("root/usr/local/sbin/valetkey-broker-routes", 'echo "$*" >> "$BROKER_UPDATE_ROOT/routes-ran"')
        self.env = {"PATH": f"{self.tmp / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "HOME": str(self.tmp), "BROKER_UPDATE_ROOT": str(self.root),
                    "FAKE_PORTS": str(self.ports), "BROKER_START_WAIT": "2",
                    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.src = self.tmp / "src"
        (self.src / "broker").mkdir(parents=True)
        shutil.copytree(ROOT / "broker/brokerlib", self.src / "broker/brokerlib",
                        ignore=shutil.ignore_patterns("__pycache__"))
        (self.src / "install.sh").write_text(INSTALL_SH)
        (self.src / "broker/CONFIG_EPOCH").write_text("1\n")
        self.git("init", "--quiet", "-b", "main")
        self.first = self.commit("first", payload="old\n")
        (self.libexec / "COMMIT").write_text(self.first + "\n")
        (self.root / "etc/valetkey-broker/update.env").write_text(f"UPDATE_REPO={self.src}\nUPDATE_BRANCH=main\n")

    def stub(self, rel, body):
        path = self.tmp / rel
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def git(self, *args):
        r = sh("git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args, cwd=self.src, env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def commit(self, title, **files):
        for name, text in {"ports": "8441 8442 8443 443\n", **files}.items():
            (self.src / name.replace("__", "/")).write_text(text)
        self.git("add", "-A")
        self.git("commit", "--quiet", "-m", title)
        return self.git("rev-parse", "HEAD")

    def install(self, answer="y\n", *role):
        return sh("bash", str(TOOL), *role, "install", env=self.env, stdin=answer)

    def bellhop(self):
        """Turn the root into a bellhop: its settings, its command and unit, its installer in the repository."""
        etc = self.root / "etc/bellhop"
        etc.mkdir()
        (etc / "bellhop.toml").write_text(f'[bellhop]\nlisten = "127.0.0.1:8460"\nspool = "{self.tmp}"\n')
        (self.root / "etc/valetkey-broker/update.env").rename(etc / "update.env")
        (self.libexec / "CONFIG_EPOCH").unlink()  # a bellhop has none: no warning about manual steps
        (self.sbin / "valetkey-bellhop").write_text("old\n")
        (self.root / "etc/systemd/system/bellhop.service").write_text("old\n")
        self.ports.write_text("8460 443\n")
        self.stub("bin/systemctl", 'echo "$*" >> "$BROKER_UPDATE_ROOT/systemctl-ran"')
        (self.src / "bellhop").mkdir()
        shutil.copy(ROOT / "bellhop/server.py", self.src / "bellhop/server.py")
        self.first = self.bellhop_commit("the bellhop's installer", payload="old\n")
        (self.libexec / "COMMIT").write_text(self.first + "\n")

    def bellhop_commit(self, title, **files):
        return self.commit(title, **{"ports": "8460 443\n", "bellhop__install-bellhop.sh": BELLHOP_INSTALL_SH, **files})

    def bellhop_files(self):
        units = self.root / "etc/systemd/system"
        return (self.payload(), (self.sbin / "valetkey-bellhop").read_text(), (units / "bellhop.service").read_text(),
                (units / "bellhop-added.service").exists())

    def payload(self):
        return (self.libexec / "payload").read_text()

    def test_installs_after_yes_and_records_the_commit(self):
        new = self.commit("second \x1b[2J title", payload="new\n")
        r = self.install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.payload(), "new\n")
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), new)
        self.assertIn("Commits:   1", r.stdout)
        self.assertNotIn("\x1b", r.stdout)  # a commit title cannot drive the console
        self.assertFalse((self.root / "var/lib/valetkey-broker-update/in-progress").exists())
        r = self.install("")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already up to date", r.stdout)
        # An update that starts but misbehaves: the owner asks for the previous code back.
        r = sh("bash", str(TOOL), "rollback", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.payload(), "old\n")
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), self.first)

    def test_cleanup_with_quoted_root(self):
        alias = self.tmp / "owner's test root"
        alias.symlink_to(self.root, target_is_directory=True)
        self.env["BROKER_UPDATE_ROOT"] = str(alias)
        result = sh("bash", str(TOOL), "update", "--dry-run", env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.root.glob("valetkey-broker-update.*")), [])

    def test_a_dry_run_shows_the_commits_and_installs_nothing(self):
        self.commit("second", payload="new\n")
        for words in (("update", "--dry-run"), ("install", "-n")):
            r = sh("bash", str(TOOL), *words, env=self.env)  # no answer to give: it does not ask
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Commits:   1", r.stdout)
            self.assertIn("Nothing installed (--dry-run)", r.stdout)
            self.assertNotIn("Install ", r.stdout + r.stderr)
            self.assertEqual(self.payload(), "old\n")
            self.assertFalse((self.root / "var/lib/valetkey-broker-update/backup").exists())
        r = sh("bash", str(TOOL), "update", "--yes", env=self.env, stdin="y\n")
        self.assertEqual((r.returncode, self.payload()), (2, "old\n"))  # an option it does not know stops it
        for words in (("--help",), ("update", "-h"), ("--bellhop", "rollback", "--help")):
            r = sh("bash", str(TOOL), *words, env=self.env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("-n, --dry-run", r.stdout)
            self.assertIn("usage: sudo valetkey-b" + ("ellhop" if "--bellhop" in words else "roker") + " update", r.stdout)
        self.assertEqual(self.payload(), "old\n")  # rollback --help put nothing back

    def test_nothing_from_the_repository_runs_or_lands_without_yes(self):
        self.commit("second", payload="new\n")
        for answer in ("", "n\n", "yes\n", "no\n", "\n", "Y\n", "yes\nn\n"):
            r = self.install(answer)
            self.assertEqual(r.returncode, 1, (answer, r.stdout, r.stderr))
            self.assertEqual(self.payload(), "old\n")
            self.assertFalse((self.root / "var/lib/valetkey-broker-update/staged").exists())
            self.assertEqual((self.libexec / "COMMIT").read_text().strip(), self.first)

    def test_config_the_new_code_rejects_changes_nothing(self):
        self.commit("second", payload="new\n")
        (self.root / "etc/valetkey-broker/routes.toml").write_text('[value.x]\norg = "nowhere"\nnodes = ["a"]\nitem = "x"\n')
        r = self.install()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rejects /etc/valetkey-broker", r.stderr)
        self.assertEqual(self.payload(), "old\n")
        self.assertFalse((self.root / "var/lib/valetkey-broker-update/backup").exists())

    def test_ports_that_do_not_come_back_restore_the_previous_code_exactly(self):
        self.commit("broken", payload="new\n", extra="added by the broken version\n", ports="8441\n")
        r = self.install()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("previous code is running", r.stderr)
        self.assertEqual(self.payload(), "old\n")
        self.assertFalse((self.libexec / "extra").exists())  # a file the failed version added is gone
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), self.first)
        self.assertEqual((self.root / "routes-ran").read_text(), "install\n")  # api.toml regenerated
        self.assertFalse((self.root / "var/lib/valetkey-broker-update/in-progress").exists())

    def test_cut_off_install_is_rolled_back_by_the_next_run(self):
        self.commit("second", payload="new\n")
        r = self.install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        state = self.root / "var/lib/valetkey-broker-update"
        (self.libexec / "payload").write_text("half-written\n")
        (state / "in-progress").write_text("x\n")
        r = self.install("")
        self.assertIn("cut off", r.stdout)
        self.assertEqual(self.payload(), "old\n")  # the copy kept by the last install
        self.assertFalse((state / "in-progress").exists())

    def test_rewritten_history_and_changed_epoch_are_called_out(self):
        self.commit("second", payload="new\n", broker__CONFIG_EPOCH="2\n")
        r = self.install("no\n")
        self.assertIn("needs manual steps first", r.stdout)
        self.assertNotIn("does not contain the installed commit", r.stdout)
        (self.libexec / "COMMIT").write_text("0" * 40 + "\n")
        r = self.install("no\n")
        self.assertIn("does not contain the installed commit", r.stdout)
        (self.libexec / "COMMIT").unlink()
        r = self.install("no\n")
        self.assertIn("does not know what it runs", r.stdout)

    def test_the_bellhop_updates_itself_with_its_own_installer_and_settings(self):
        self.bellhop()
        new = self.bellhop_commit("second", payload="new\n", broker__CONFIG_EPOCH="2\n")
        r = self.install("y\n", "--bellhop")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("/etc/bellhop is valid", r.stdout)
        self.assertNotIn("manual steps", r.stdout)  # the broker's settings number means nothing here
        self.assertEqual(self.bellhop_files(), ("new\n", "new\n", "old\n", True))
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), new)
        r = sh("bash", str(TOOL), "--bellhop", "rollback", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.bellhop_files(), ("old\n", "old\n", "old\n", False))  # its command and units too
        self.assertIn("restart bellhop.service valetkey-broker-front.service", (self.root / "systemctl-ran").read_text())
        self.assertFalse((self.root / "routes-ran").exists())  # no broker routes on a bellhop
        r = sh("bash", str(TOOL), "--bellhop", "setup", "https://github.com/acme/valetkey.git", env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sudo valetkey-bellhop update", r.stdout)
        self.assertIn("acme", (self.root / "etc/bellhop/update.env").read_text())

    def test_a_bellhop_update_that_fails_changes_nothing(self):
        self.bellhop()
        self.bellhop_commit("its installer fails though the ports listen", payload="new\n", status="1\n")
        r = self.install("y\n", "--bellhop")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("its installer exited 1", r.stderr)
        self.assertEqual(self.bellhop_files(), ("old\n", "old\n", "old\n", False))
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), self.first)
        (self.root / "etc/bellhop/bellhop.toml").write_text("[bellhop\n")
        r = self.install("y\n", "--bellhop")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rejects /etc/bellhop/bellhop.toml", r.stderr)
        self.assertEqual(self.payload(), "old\n")

    GITHUB = "https://github.com/example/valetkey.git"

    def web(self, *words, role=()):
        """web-update with the repository named as on GitHub (git is told where that really is) and
        the broker as two files: what it approved and how it answers a proposal."""
        etc = self.root / ("etc/bellhop" if role else "etc/valetkey-broker")
        (etc / "update.env").write_text(f"UPDATE_REPO={self.GITHUB}\nUPDATE_BRANCH=main\n")
        env = dict(self.env, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"url.{self.src}.insteadOf",
                   GIT_CONFIG_VALUE_0=self.GITHUB)
        return sh("bash", str(TOOL), *role, "web-update", *words, env=env)

    def approve(self, *updates):
        (self.root / "approved").write_text(json.dumps({"grants": [], "updates": [
            {"id": f"{n:040x}", "tool": "valetkey", "source": "git:example/valetkey", "version": v, **more}
            for n, (v, more) in enumerate(updates, 1)]}))

    def proposed(self):
        text = (self.root / "proposed").read_text()
        return json.loads(text[text.index('{"'):])

    def test_web_update_proposes_the_newest_commit_and_installs_only_the_one_approved(self):
        (self.libexec / "bin").mkdir()
        self.stub("root/usr/local/libexec/valetkey-broker/bin/valetkey-broker-approval",
                  'case $1 in update-approved) cat "$BROKER_UPDATE_ROOT/approved" ;;\n'
                  'update-propose) cat > "$BROKER_UPDATE_ROOT/proposed"; cat "$BROKER_UPDATE_ROOT/answer" ;; esac')
        self.approve()
        (self.root / "answer").write_text("201\n")
        r = self.web("on")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("up to date", r.stdout)
        units = self.root / "etc/systemd/system"
        self.assertIn(f"ExecStart={TOOL} web-update run", (units / "valetkey-broker-update-web.service").read_text())
        second = self.commit("second \x1b[2J title", payload="new\n")
        r = self.web("run")
        self.assertIn("proposed: approve it on the broker's entry page", r.stdout)
        self.assertEqual(self.proposed(), {"valetkey": "update", "repo": "example/valetkey", "from": self.first,
                                           "to": second, "count": 1, "titles": ["second [2J title"]})
        self.assertEqual(self.payload(), "old\n")  # a proposal installs nothing
        # What the broker hands back is checked here: another repository, a tool, a commit that is not on the branch.
        self.git("checkout", "--quiet", "-b", "side", self.first)
        side = self.commit("pushed to another branch", payload="side\n")
        self.git("checkout", "--quiet", "main")
        self.approve((second, {"source": "git:evil/valetkey"}), (second, {"tool": "vercel"}), (side, {}),
                     ("f" * 40, {}), ("main", {}), (second, {"id": "../x"}))
        r = self.web("run")
        self.assertEqual((r.returncode, self.payload()), (0, "old\n"), r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("not installed"), 2)  # the side commit and the unknown one
        third = self.commit("third", payload="newer\n")
        self.approve((second, {"id": "a" * 40}))
        r = self.web("run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"Approved on the broker's page: {self.first[:7]} -> {second[:7]}", r.stdout)
        self.assertEqual(self.payload(), "new\n")  # the commit that was approved, not the branch's newest
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), second)
        self.assertEqual((self.proposed()["from"], self.proposed()["to"]), (second, third))
        self.approve((second, {"id": "a" * 40}), (self.first, {"id": "b" * 40}))  # never backwards
        r = self.web("run")
        self.assertEqual((self.libexec / "COMMIT").read_text().strip(), second, r.stdout)

        # A commit that does not come up is put back, and its approval is not tried again.
        broken = self.commit("broken", payload="bad\n", ports="8441\n")
        self.approve((broken, {"id": "c" * 40}))
        r = self.web("run")
        self.assertEqual((r.returncode, self.payload()), (1, "new\n"), r.stdout)
        (self.root / "answer").write_text("409\n")
        r = self.web("run")
        self.assertEqual((r.returncode, self.payload()), (0, "new\n"), r.stdout + r.stderr)
        self.assertIn("approved and tried before", r.stdout)
        # Manual steps and a rewritten branch are left for the console.
        self.commit("needs steps", broker__CONFIG_EPOCH="2\n")
        self.assertIn("needs manual steps first", self.web("run").stderr)
        (self.libexec / "COMMIT").write_text("0" * 40 + "\n")
        self.assertIn("rewritten or moved backwards", self.web("run").stderr)
        self.assertEqual(self.web("off").returncode, 0)
        self.assertFalse((units / "valetkey-broker-update-web.timer").exists())
        self.assertEqual(self.web("sometimes").returncode, 2)

    def test_a_bellhop_asks_the_broker_named_in_its_settings(self):
        self.bellhop()
        self.assertIn("names no broker", self.web("run", role=("--bellhop",)).stderr)
        with open(self.root / "etc/bellhop/bellhop.toml", "a") as f:
            f.write('broker = "https://valetkey-broker.example.ts.net"\n')
        self.stub("bin/curl", 'case "$*" in *bellhop-grants*) cat "$BROKER_UPDATE_ROOT/approved" ;;\n'
                  '*route-requests*) echo "$*" > "$BROKER_UPDATE_ROOT/proposed"; cat >> "$BROKER_UPDATE_ROOT/proposed"; '
                  'printf 201 ;; esac')
        new = self.bellhop_commit("second", payload="new\n")
        self.approve()
        r = self.web("on", role=("--bellhop",))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"ExecStart={TOOL} --bellhop web-update run",
                      (self.root / "etc/systemd/system/valetkey-broker-update-web.service").read_text())
        self.assertIn("https://valetkey-broker.example.ts.net/entry/v1/route-requests", (self.root / "proposed").read_text())
        self.assertEqual((self.proposed()["to"], self.payload()), (new, "old\n"))
        self.approve((new, {}))
        r = self.web("run", role=("--bellhop",))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.bellhop_files(), ("new\n", "new\n", "old\n", True))
        self.assertIn("up to date", r.stdout)
        # A rollback keeps the hourly pass: its units are among the files put back.
        r = sh("bash", str(TOOL), "--bellhop", "rollback", env=self.env)
        self.assertTrue((self.root / "etc/systemd/system/valetkey-broker-update-web.timer").exists())

    def test_setup_for_a_public_repository_needs_no_key(self):
        r = sh("bash", str(TOOL), "setup", "https://github.com/acme/valetkey.git", env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "etc/valetkey-broker/update.env").read_text(),
                         "UPDATE_REPO=https://github.com/acme/valetkey.git\nUPDATE_BRANCH=main\n")
        self.assertFalse((self.root / "etc/credstore.encrypted").exists())
        r = sh("bash", str(TOOL), "setup", "https://example.com/acme/valetkey.git", env=self.env)
        self.assertEqual(r.returncode, 1)

    def test_refuses_without_setup_and_without_root(self):
        (self.root / "etc/valetkey-broker/update.env").unlink()
        r = self.install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not set up", r.stderr)
        if os.geteuid() != 0:
            env = {k: v for k, v in self.env.items() if k != "BROKER_UPDATE_ROOT"}
            r = sh("bash", str(TOOL), "install", env=env)
            self.assertEqual(r.returncode, 1)
            self.assertIn("sudo", r.stderr)


if __name__ == "__main__":
    unittest.main()
