"""Offline trusted-server SSH tests. Fake ssh and vault communicate only with the harness."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CONFIG = """[lab]
address = 192.168.30.12
port = 2222
user = operator
org = local
route = ssh-lab
"""


class TrustedSSH(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.helper = self.root / "share/valetkey/ssh"
        self.config = self.root / "ssh.conf"
        self.config.write_text(CONFIG)
        self.mod = runpy.run_path(str(ROOT / "client/ssh"))["main"].__globals__
        self.mod["CONFIG"] = self.config
        self.mod["HOST_KEYS"] = self.root / "ssh_known_hosts"
        self.mod["HOST_KEYS"].touch()

    def install(self, *options):
        subprocess.run(["bash", str(ROOT / "install.sh"), "client", "--prefix", str(self.bin),
                        "--broker-url", "https://broker.example.ts.net", *options],
                       env={"HOME":str(self.root), "PATH":os.environ["PATH"]},
                       capture_output=True, check=True, timeout=30)

    def test_role_and_command_surface(self):
        for options in [("--agent",), (), ("--owner",)]:
            self.install(*options)
            trusted = not options
            self.assertEqual(self.helper.exists(), trusted)
            cli = self.bin / "valetkey"
            self.assertEqual("ssh ALIAS" in subprocess.check_output([cli, "--help"], text=True), trusted)
            result = subprocess.run([cli, "ssh", "--help"], capture_output=True)
            self.assertEqual(result.returncode == 0, trusted)
            for arguments in (["lab"], ["lab", "id"], ["-oProxyCommand=extra", "lab"]):
                result = subprocess.run([cli, "ssh", *arguments], capture_output=True, stdin=subprocess.DEVNULL)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_only_configured_private_addresses_and_simple_names(self):
        self.assertEqual(self.mod["profile"]("lab"), ("192.168.30.12", "2222", "operator", "local/ssh-lab", "password"))
        for alias in ("other", "../lab", "-F", "DEFAULT"):
            with self.assertRaises(ValueError):
                self.mod["profile"](alias)
        for old, new in ([("192.168.30.12", value) for value in
                          ("127.0.0.1", "169.254.1.1", "172.32.0.1", "203.0.113.1", "example.com", "::1")]
                         + [("2222", "65536"), ("2222", "0"), ("operator", "root"), ("operator", "-o"),
                            ("local", "other"), ("ssh-lab", "../other"), ("ssh-lab", "ssh-lab\npassword = x")]):
            self.config.write_text(CONFIG.replace(old, new))
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.mod["profile"]("lab")

    def test_ssh_policy(self):
        args = self.mod["command"]("lab", *self.mod["profile"]("lab")[:3])
        self.assertEqual(args[:4], ["/usr/bin/ssh", "-F", "/dev/null", "-t"])
        self.assertEqual(args[-5:], ["-p", "2222", "-l", "operator", "192.168.30.12"])
        for arg in ("StrictHostKeyChecking=yes", "HostKeyAlias=valetkey-lab",
                    "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=" + str(self.mod["HOST_KEYS"]),
                    "PreferredAuthentications=password", "NumberOfPasswordPrompts=1",
                    "ClearAllForwardings=yes", "ControlPath=none", "ForwardAgent=no", "EscapeChar=none"):
            self.assertIn("-o" + arg, args)

    def test_broker_denials_and_invalid_values(self):
        self.install()
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME":str(self.root / ".config")}):
            for rc, data in ((2,b"error"), (0,b""), (0,b"x"*513), (0,b"1\n2"), (0,b"1\r"), (0,b"1\0")):
                with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], rc, data)):
                    with self.assertRaises(ValueError):
                        self.mod["password"]("local/ssh-lab")

    def test_one_prompt_only_no_value_in_arguments_or_environment(self):
        self.install()
        self.mod["__file__"] = str(self.helper)
        fake = self.bin / "fake-ssh"
        self.mod["SSH"] = str(fake)
        marker = self.root / "calls"
        (self.bin / "vault").write_text(f"""
import os, sys
assert os.environ['VAULT_ADDR'] == 'https://broker.example.ts.net'
assert sys.argv[1:] == ['kv','get','-field=value','local/ssh-lab']
with open({str(marker)!r},'a') as out:
    out.write('called')
sys.stdout.buffer.write(bytes(range(65, 91)))
""")
        def run(script):
            fake.write_text(f"#!{sys.executable}\nimport os, sys, subprocess\n" + script)
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME":str(self.root / ".config"),
                                              "VAULT_ADDR":"http://wrong", "SSH_AUTH_SOCK":"wrong"}):
                return self.mod["connect"]("lab", *self.mod["profile"]("lab"))

        # OpenSSH exits before asking for a password on host verification failure.
        self.assertEqual(run("sys.exit(255)"), 255)
        with self.assertRaises(ValueError):
            run("subprocess.run([os.environ['SSH_ASKPASS'], 'confirm?'], capture_output=True)")
        self.assertFalse(marker.exists())
        self.assertEqual(run("""
assert 'SSH_AUTH_SOCK' not in os.environ and 'VAULT_ADDR' not in os.environ
assert os.environ['SSH_ASKPASS_REQUIRE'] == 'force'
args = [os.environ['SSH_ASKPASS'], "operator@valetkey-lab's password: "]
response = subprocess.run(args, capture_output=True, timeout=5)
assert response.returncode == 0 and response.stdout == bytes(range(65,91)) + bytes([10])
assert not response.stderr and response.stdout[:-1].decode() not in repr([sys.argv, dict(os.environ)])
assert subprocess.run(args, capture_output=True, timeout=5).returncode != 0
"""), 0)
        self.assertEqual(marker.read_text(), "called")

    def test_worker_uses_fixed_command_with_no_terminal_or_output(self):
        self.install()
        self.mod["__file__"] = str(self.helper)
        target = self.mod["profile"]("lab")
        self.mod["HOST_KEYS"].write_text("valetkey-lab ssh-ed25519 synthetic\n")
        digest, pin = self.mod["binding"]("lab",target)
        self.mod["HOST_KEYS"].write_text("valetkey-lab ssh-ed25519 changed\n")
        self.assertNotEqual(digest,self.mod["binding"]("lab",target)[0])
        self.assertNotEqual(digest,self.mod["binding"]("lab",("192.168.30.13",*target[1:]))[0])
        (self.bin / "vault").write_text("print('fixture',end='')")
        fake = self.bin / "fake-ssh"
        fake.write_text(f"#!{sys.executable}\n" + """
import os, sys, subprocess
from pathlib import Path
assert '-T' in sys.argv and '-t' not in sys.argv
assert sys.argv[-1] == '/usr/local/libexec/valetkey/task-snapshot'
assert all(os.path.samefile(fd, os.devnull) for fd in (0,1,2))
pins = next(opt.split('=',1)[1] for opt in sys.argv if opt.startswith('-oUserKnownHostsFile='))
assert Path(pins).read_text() == 'valetkey-lab ssh-ed25519 synthetic\\n'
args = [os.environ['SSH_ASKPASS'], "operator@valetkey-lab's password: "]
assert subprocess.check_output(args) == b'fixture\\n'
""")
        fake.chmod(0o755)
        self.mod["SSH"] = str(fake)
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME":str(self.root / ".config")}):
            rc = self.mod["connect"]("lab",*target,operation="task-snapshot",pin=pin)
        self.assertEqual(rc,0)
        for name in ("task-a;id","task-../x","sh","health extra"):
            with self.assertRaises(ValueError):
                self.mod["executable"](name)

    def test_key_profile_and_password_compatibility(self):
        import hashlib
        import json
        mod = self.mod
        mod["HOST_KEYS"].write_text("valetkey-lab ssh-ed25519 fixture\n")
        original = mod["profile"]("lab")
        digest, line = mod["binding"]("lab", original)
        legacy = json.dumps(["lab", *original[:4], line]).encode()
        self.assertEqual(digest, hashlib.sha256(legacy).hexdigest())
        self.config.write_text(CONFIG + "auth = password\n")
        self.assertEqual(original, mod["profile"]("lab"))
        self.config.write_text(CONFIG + "auth = key\n")
        target = mod["profile"]("lab")
        self.assertEqual(target[4], "key")
        self.assertNotEqual(digest, mod["binding"]("lab",target)[0])
        self.config.write_text(CONFIG + "auth = automatic\n")
        with self.assertRaises(ValueError):
            mod["profile"]("lab")

    def test_key_auth_uses_private_agent_and_no_password_fallback(self):
        mod = self.mod
        args = mod["command"]("lab", "192.168.30.12", "22", "operator", agent="/tmp/test/socket")
        for option in ("BatchMode=yes","IdentityFile=none","IdentityAgent=/tmp/test/socket",
                       "ForwardAgent=no","PreferredAuthentications=publickey","PubkeyAuthentication=yes",
                       "PasswordAuthentication=no","KbdInteractiveAuthentication=no","StrictHostKeyChecking=yes"):
            self.assertIn("-o" + option, args)
        with mock.patch.dict(mod, credential=mock.Mock(return_value=b"invalid")), mock.patch("subprocess.run") as add:
            with self.assertRaises(ValueError):
                mod["load_identity"]("/tmp/test/socket","local/ssh-lab")
            add.assert_not_called()

    def test_key_import_pipe_lifetime_and_cleanup_on_failure(self):
        fixture = b"-----BEGIN OPENSSH PRIVATE KEY-----\r\nfixture\r\n-----END OPENSSH PRIVATE KEY-----"
        for rc in (0, 1):
            with mock.patch.dict(self.mod, credential=lambda ref:fixture), \
                    mock.patch.object(Path, "is_socket",return_value=True), \
                    mock.patch("subprocess.Popen") as start, mock.patch("subprocess.run") as add:
                add.return_value.returncode = rc
                def use():
                    with self.mod["key_agent"](str(self.root),"local/ssh-lab") as path:
                        self.assertEqual(path, str(self.root / "agent"))
                if rc:
                    with self.assertRaises(ValueError):
                        use()
                else:
                    use()
                start.return_value.terminate.assert_called_once()
                start.return_value.wait.assert_called_once()
                self.assertEqual(start.call_args.kwargs["env"], {})
                self.assertEqual(add.call_args.args[0], ["/usr/bin/ssh-add","-t","60","-"])
                opts = add.call_args.kwargs
                self.assertEqual(opts["input"], fixture.replace(b"\r\n",b"\n")+b"\n")
                self.assertEqual(opts["env"], {"SSH_AUTH_SOCK":str(self.root/"agent"),"SSH_ASKPASS_REQUIRE":"never"})
                self.assertTrue(opts["start_new_session"])
                self.assertEqual((opts["stdout"],opts["stderr"]),(subprocess.DEVNULL,subprocess.DEVNULL))
                self.assertFalse(list(self.root.glob("agent*")))
