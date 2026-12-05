"""install.sh claude: merges ValetKey's rules into Claude Code's CLAUDE.md and settings.json."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "agents" / "claude-setup.py"


class ClaudeSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.settings = Path(self.tmp.name) / "claude" / "settings.json"
        self.rules = Path(self.tmp.name) / "claude" / "CLAUDE.md"
        self.codex = Path(self.tmp.name) / "codex" / "AGENTS.md"   # folder absent: Codex not installed

    def run_setup(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--settings", str(self.settings), "--claude-md", str(self.rules),
             "--codex-md", str(self.codex),
             "--broker-url", "https://broker.example.ts.net", "--bellhop-url", "",
             "--policy", str(Path(self.tmp.name) / "no-policy.json"),
             "--local-rules", str(Path(self.tmp.name) / "no-local.md"), *args],
            input=stdin, capture_output=True, text=True, timeout=30)

    def test_recommended_answers_merge_and_keep_what_was_there(self):
        self.settings.parent.mkdir()
        self.settings.write_text(json.dumps({
            "enabledPlugins": {"claude-mem@thedotmack": True},
            "model": "kept", "permissions": {"allow": ["Bash(git status *)"], "deny": ["Read(~/mine/**)"]},
            "sandbox": {"network": {"allowedDomains": ["github.com"]}}}))
        self.rules.write_text("# My own notes\n\nKeep this line.\n")
        r = self.run_setup("--yes", "--hide-env", "SOME_TOKEN")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = json.loads(self.settings.read_text())
        self.assertEqual(s["enabledPlugins"], {"claude-mem@thedotmack": True})
        self.assertEqual(s["model"], "kept")
        self.assertEqual(s["permissions"]["allow"], ["Bash(git status *)"])
        deny = s["permissions"]["deny"]
        for rule in ("Read(~/mine/**)", "Read(~/.ssh/**)", "Read(~/.netrc)", "Bash(printenv*)", "Bash(vault *)"):
            self.assertIn(rule, deny)
        # A pattern without a fixed folder (**/.env) becomes one sandbox mount per match: none added.
        self.assertFalse([r for r in deny if r.startswith("Read(**")])
        self.assertFalse([p for p in s["sandbox"]["filesystem"]["denyRead"] if p.startswith("**")])
        self.assertTrue(s["sandbox"]["enabled"])
        self.assertIn("~/.ssh", s["sandbox"]["filesystem"]["denyRead"])
        self.assertEqual(s["sandbox"]["network"]["allowedDomains"], ["github.com", "broker.example.ts.net"])
        self.assertEqual(s["sandbox"]["credentials"]["envVars"], [{"name": "SOME_TOKEN", "mode": "deny"}])
        self.assertTrue(s["disableClaudeAiConnectors"])
        self.assertNotIn("allowUnsandboxedCommands", s["sandbox"])     # not a recommended default
        text = self.rules.read_text()
        self.assertTrue(text.startswith("# My own notes\n\nKeep this line.\n"))
        self.assertIn("valetkey:begin", text)
        self.assertEqual(len(list(self.settings.parent.glob("*.before-valetkey-*"))), 2)

    def test_running_twice_changes_nothing(self):
        self.assertEqual(self.run_setup("--yes").returncode, 0)
        first = (self.settings.read_text(), self.rules.read_text())
        again = self.run_setup("--yes")
        self.assertIn("Already up to date", again.stdout)
        self.assertEqual((self.settings.read_text(), self.rules.read_text()), first)
        self.assertEqual(first[1].count("valetkey:begin"), 1)

    def test_answers_decide_what_is_blocked(self):
        # rules: no, sandbox: yes, files: no, commands: yes, connectors: no, escape: yes, no variables, write: yes
        r = self.run_setup(stdin="n\ny\nn\ny\nn\ny\n\ny\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = json.loads(self.settings.read_text())
        self.assertIn("Bash(printenv*)", s["permissions"]["deny"])
        self.assertNotIn("Read(~/.ssh/**)", s["permissions"]["deny"])
        self.assertNotIn("disableClaudeAiConnectors", s)
        self.assertIs(s["sandbox"]["allowUnsandboxedCommands"], False)
        self.assertFalse(self.rules.exists())

    def test_declining_at_the_end_and_dry_run_write_nothing(self):
        self.assertIn("Nothing written", self.run_setup(stdin="y\ny\ny\ny\ny\nn\n\nn\n").stdout)
        self.assertIn("Nothing written", self.run_setup("--yes", "--dry-run").stdout)
        self.assertFalse(self.settings.exists())
        self.assertFalse(self.rules.exists())

    def test_final_prompt_rejects_words_blank_and_uppercase(self):
        for invalid in ("yes", "no", "", "Y", "nope"):
            with self.subTest(answer=invalid):
                r = self.run_setup(stdin="y\ny\ny\ny\ny\nn\n\n" + invalid + "\n")
                self.assertIn("Enter y or n.", r.stdout)
                self.assertIn("Nothing written.", r.stdout)
                self.assertFalse(self.settings.exists())
                self.assertFalse(self.rules.exists())

    def test_broken_settings_and_values_as_names_are_refused(self):
        self.settings.parent.mkdir()
        self.settings.write_text("{ not json")
        r = self.run_setup("--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.settings.read_text(), "{ not json")
        self.settings.write_text("{}")
        r = self.run_setup("--yes", "--hide-env", "TOKEN=abc123")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.settings.read_text(), "{}")

    def test_codex_gets_the_same_rules_when_installed(self):
        self.assertEqual(self.run_setup("--yes").returncode, 0)
        self.assertFalse(self.codex.exists())          # no ~/.codex: not offered
        self.codex.parent.mkdir()
        self.codex.write_text("# Mine\n")
        policy = Path(self.tmp.name) / "policy.json"   # the Claude-only policy does not cover Codex
        policy.write_text(json.dumps({"claudeMd": (ROOT / "agents" / "credential-rules.md").read_text()}))
        r = self.run_setup("--yes", "--policy", str(policy))
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.codex.read_text()
        self.assertTrue(text.startswith("# Mine\n"))
        self.assertIn("valetkey:begin", text)
        self.assertIn("assess it first", text)

    def test_running_again_with_no_undoes_only_what_valetkey_added(self):
        self.settings.parent.mkdir()
        self.settings.write_text(json.dumps({"permissions": {"deny": ["Read(~/.ssh/**)", "Read(~/mine/**)"]}}))
        self.rules.write_text("# Mine\n")
        self.codex.parent.mkdir()
        self.codex.write_text("# Codex mine\n")
        self.assertEqual(self.run_setup("--yes").returncode, 0)
        self.assertIn("valetkey:begin", self.codex.read_text())
        # Second run: no to everything, Enter for variables, then write.
        r = self.run_setup(stdin="n\nn\nn\nn\nn\nn\nn\n\ny\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = json.loads(self.settings.read_text())
        self.assertEqual(s["permissions"]["deny"], ["Read(~/.ssh/**)", "Read(~/mine/**)"])  # the owner's own stay
        self.assertNotIn("enabled", s["sandbox"])                  # ValetKey turned it on, so it goes
        self.assertNotIn("disableClaudeAiConnectors", s)
        self.assertEqual(s["sandbox"]["filesystem"]["denyRead"], [])
        self.assertEqual(self.rules.read_text(), "# Mine\n")
        self.assertEqual(self.codex.read_text(), "# Codex mine\n")
        again = self.run_setup("--yes")                            # and yes puts it all back
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("valetkey:begin", self.rules.read_text())
        self.assertTrue(json.loads(self.settings.read_text())["sandbox"]["enabled"])

    def test_a_new_broker_address_replaces_the_old_one(self):
        self.settings.parent.mkdir()
        self.settings.write_text(json.dumps({"sandbox": {"network": {"allowedDomains": ["github.com"]}}}))
        self.assertEqual(self.run_setup("--yes").returncode, 0)
        r = self.run_setup("--yes", "--broker-url", "https://broker2.example.ts.net")
        self.assertEqual(r.returncode, 0, r.stderr)
        domains = json.loads(self.settings.read_text())["sandbox"]["network"]["allowedDomains"]
        self.assertEqual(domains, ["github.com", "broker2.example.ts.net"])

    def test_a_setting_the_owner_had_already_is_kept_on_no(self):
        self.settings.parent.mkdir()
        self.settings.write_text(json.dumps({"sandbox": {"enabled": True}}))
        self.assertEqual(self.run_setup("--yes").returncode, 0)
        r = self.run_setup(stdin="n\nn\nn\nn\nn\nn\n\ny\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIs(json.loads(self.settings.read_text())["sandbox"]["enabled"], True)

    def test_rules_already_in_the_root_policy_are_not_added_twice(self):
        policy = Path(self.tmp.name) / "policy.json"
        policy.write_text(json.dumps({"claudeMd": (ROOT / "agents" / "credential-rules.md").read_text() + "\nmore"}))
        r = self.run_setup("--yes", "--policy", str(policy))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("already gives the agent", r.stdout)
        self.assertFalse(self.rules.exists())
        self.assertTrue(json.loads(self.settings.read_text())["sandbox"]["enabled"])

    def test_refresh_updates_the_rules_where_they_are_and_nothing_else(self):
        rules = (ROOT / "agents" / "credential-rules.md").read_text()
        bellhop = (ROOT / "bellhop" / "agent-rules.md").read_text()
        policy = Path(self.tmp.name) / "policy.json"
        policy.write_text(json.dumps({"allowManagedMcpServersOnly": True, "allowedMcpServers": [{"serverUrl": "x"}],
                                      "claudeMd": rules.replace("\n## ", "\nold line\n## ", 1) + "\n" + bellhop}))
        self.codex.parent.mkdir()
        begin = "<!-- valetkey:begin (written by `install.sh claude`; edit the source files, not this block) -->"
        self.codex.write_text("# Mine\n\n" + begin + "\n" + rules.splitlines()[0] + "\nold\n<!-- valetkey:end -->\nafter\n")
        self.settings.parent.mkdir()
        self.rules.write_text("# Only my notes\n")
        r = self.run_setup("--refresh-rules", "--policy", str(policy))
        self.assertEqual(r.returncode, 0, r.stderr)
        p = json.loads(policy.read_text())
        begin = "<!-- valetkey:begin (written by `install.sh claude`; edit the source files, not this block) -->"
        marked = begin + "\n" + (rules + "\n" + bellhop).strip() + "\n<!-- valetkey:end -->\n"
        self.assertEqual(p["claudeMd"], marked)  # the bellhop's rules stay with them; marked from now on
        # Text the owner adds around the marked part survives the next refresh.
        policy.write_text(json.dumps({**p, "claudeMd": "Mine before.\n\n" + marked.replace(bellhop.splitlines()[2], "stale")
                                      + "\nMine after.\n"}))
        self.assertEqual(self.run_setup("--refresh-rules", "--policy", str(policy)).returncode, 0)
        self.assertEqual(json.loads(policy.read_text())["claudeMd"], "Mine before.\n\n" + marked + "Mine after.\n")
        self.assertEqual(p["allowedMcpServers"], [{"serverUrl": "x"}])
        codex = self.codex.read_text()
        self.assertTrue(codex.startswith("# Mine\n\n") and codex.endswith("<!-- valetkey:end -->\nafter\n"))
        self.assertIn(rules.strip(), codex)
        self.assertNotIn("\nold\n", codex)
        self.assertNotIn(bellhop.splitlines()[0], codex)               # it had none before
        self.assertEqual(self.rules.read_text(), "# Only my notes\n")  # no rules there: none added
        self.assertFalse(self.settings.exists())
        self.assertEqual(self.run_setup("--refresh-rules", "--policy", str(policy)).stdout, "")  # up to date: no writes
        self.assertEqual(len(list(Path(self.tmp.name).rglob("*.before-valetkey-*"))), 2)  # policy (one name per second) and AGENTS.md

    def test_the_owners_local_lines_follow_valetkeys_rules_through_a_refresh(self):
        rules = (ROOT / "agents" / "credential-rules.md").read_text()
        local = Path(self.tmp.name) / "rules.local.md"
        local.write_text("## This machine\n\nThe owner's own line.\n")
        policy = Path(self.tmp.name) / "policy.json"
        policy.write_text(json.dumps({"claudeMd": rules}))
        r = self.run_setup("--refresh-rules", "--policy", str(policy), "--local-rules", str(local))
        self.assertEqual(r.returncode, 0, r.stderr)
        text = json.loads(policy.read_text())["claudeMd"]
        self.assertIn(rules.strip() + "\n\n## This machine\n\nThe owner's own line.\n<!-- valetkey:end -->", text)

    def test_older_rules_in_the_policy_still_count_as_there(self):
        policy = Path(self.tmp.name) / "policy.json"
        policy.write_text(json.dumps({"claudeMd": "# Credential safety memory — ValetKey\nan older text\n"}))
        r = self.run_setup("--yes", "--policy", str(policy))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.rules.exists())


if __name__ == "__main__":
    unittest.main()
