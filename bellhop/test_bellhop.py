"""bellhop and client against synthetic fixtures only: a fake tool with a fake login, a fake MCP server.

Run from the repository root:  python3 -m unittest bellhop/test_bellhop.py
"""
import contextlib
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import server as bellhop_server  # noqa: E402
import sweep  # noqa: E402
import updates  # noqa: E402

spec = importlib.util.spec_from_file_location("fakemcp", os.path.join(HERE, "fakes", "fakemcp.py"))
fakemcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fakemcp)

LOGIN = "synthetic-login-must-not-leave-the-bellhop"
MCP_KEY = "Bearer synthetic-mcp-key-must-not-leave-the-bellhop"
OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({})).open


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % server.server_address[1]


class FakeBroker(http.server.BaseHTTPRequestHandler):
    """Stands in for the broker's entry service: takes proposals, hands out the approved commands."""
    grants, updates, installs, asked, fetches, up = [], [], [], [], 0, True

    def log_message(self, *a):
        pass

    def answer(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        FakeBroker.asked.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.answer(201, {"id": "ab" * 20})

    def do_GET(self):
        FakeBroker.fetches += 1
        self.answer(200 if FakeBroker.up else 503, {"grants": FakeBroker.grants, "updates": FakeBroker.updates,
                                                     "installs": FakeBroker.installs}
                    if self.path == "/entry/v1/bellhop-grants" else {})


class Bellhop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.home, os.environ["HOME"] = os.environ.get("HOME"), os.path.join(cls.tmp, "home")
        os.makedirs(os.path.join(os.environ["HOME"], ".config", "fakefield"))
        with open(os.path.join(os.environ["HOME"], ".config", "fakefield", "credentials.json"), "w") as f:
            f.write(LOGIN)
        with open(os.path.join(cls.tmp, "mcp.key"), "w") as f:
            f.write(MCP_KEY + "\n")
        cls.mcp = fakemcp.make_server(("127.0.0.1", 0), MCP_KEY)
        mcp_url = serve(cls.mcp)
        cls.broker = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeBroker)
        cls.broker_url = serve(cls.broker)
        cls.config = os.path.join(cls.tmp, "bellhop.toml")
        with open(cls.config, "w") as f:
            f.write(f"""
[bellhop]
identity = "address"
spool = "{cls.tmp}/spool"
max_upload_mb = 1
broker = "{cls.broker_url}"
[address]
"127.0.0.1" = "agent"
[tool.fakefield]
command = "{HERE}/fakes/fakefield"
callers = ["agent"]
allow = ["whoami", "upload", "make", "fail", "tree"]
deny = ["--debug"]
never = ["export"]
[tool.private]
command = "{HERE}/fakes/fakefield"
callers = ["someone-else"]
allow = ["whoami"]
[mcp.fakemcp]
upstream = "{mcp_url}/mcp"
header = "Authorization"
value_file = "{cls.tmp}/mcp.key"
callers = ["agent"]
[mcp.private]
upstream = "{mcp_url}/mcp"
callers = ["someone-else"]
""")
        cls.audit = io.StringIO()
        cls.bellhop = bellhop_server.build_server(cls.config, "127.0.0.1:0", audit_out=cls.audit)
        cls.url = serve(cls.bellhop)

    @classmethod
    def tearDownClass(cls):
        for server in (cls.bellhop, cls.mcp, cls.broker):
            server.shutdown()
            server.server_close()
        os.environ["HOME"] = cls.home or "/"
        shutil.rmtree(cls.tmp)

    def http(self, method, path, data=None, headers=None):
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers or {})
        try:
            with OPEN(req, timeout=20) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def logged(self, text):
        """The audit line is written after the reply is sent, so it can arrive a moment later."""
        end = time.monotonic() + 5
        while text not in self.audit.getvalue() and time.monotonic() < end:
            time.sleep(0.01)
        return text in self.audit.getvalue()

    def run_tool(self, tool, args, files=()):
        status, body = self.http("POST", "/run/" + tool, json.dumps({"args": args, "files": list(files)}).encode())
        return status, (json.loads(body) if status == 200 else body.decode())

    def test_tool_runs_with_the_bellhop_login_and_never_shows_it(self):
        status, out = self.run_tool("fakefield", ["whoami"])
        self.assertEqual((status, out["exit"], out["stdout"]), (200, 0, "signed in\n"))
        self.assertNotIn(LOGIN, json.dumps(out))

    def test_uploaded_file_reaches_the_tool_under_the_bellhop_name(self):
        data = b"scene bytes" * 1000
        status, fid = self.http("PUT", "/file?ext=png", data)
        self.assertEqual(status, 200)
        fid = fid.decode().strip()
        self.assertRegex(fid, r"^[a-f0-9]{32}\.png$")
        status, out = self.run_tool("fakefield", ["upload", fid], [fid])
        self.assertEqual(status, 200)
        self.assertIn(hashlib.sha256(data).hexdigest(), out["stdout"])
        self.assertEqual(self.run_tool("fakefield", ["upload", fid], [fid])[0], 400)  # used once, then gone

    def tar(self, add):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            add(tar)
        status, fid = self.http("PUT", "/file", raw.getvalue())
        self.assertEqual(status, 200)
        return fid.decode().strip()

    def test_a_folder_sent_along_is_unpacked_as_plain_files_and_nothing_else(self):
        def member(name, data=b"", **more):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            for k, v in more.items():
                setattr(info, k, v)
            return info, io.BytesIO(data)

        def site(tar):
            tar.addfile(*member("./index.html", b"<p>hello</p>"))
            tar.addfile(*member("./sub", type=tarfile.DIRTYPE, mode=0o755))
            tar.addfile(*member("./sub/app.js", b"run()"))
        fid = self.tar(site)
        status, body = self.http("POST", "/run/fakefield", json.dumps(
            {"args": ["tree", fid], "files": [fid], "folders": [fid]}).encode())
        self.assertEqual((status, json.loads(body)["stdout"].split(), json.loads(body)["files"]),
                         (200, ["index.html", "sub/app.js"], []))
        bad = (lambda tar: tar.addfile(*member("../outside.txt", b"x")),
               lambda tar: tar.addfile(*member("/etc/outside.txt", b"x")),
               lambda tar: tar.addfile(*member("./login", type=tarfile.SYMTYPE, linkname="/etc/passwd")),
               lambda tar: tar.addfile(*member("./twin", type=tarfile.LNKTYPE, linkname="index.html")),
               lambda tar: tar.addfile(*member("./pipe", type=tarfile.FIFOTYPE)))
        for add in bad:
            fid = self.tar(add)
            status, body = self.http("POST", "/run/fakefield", json.dumps(
                {"args": ["tree", fid], "files": [fid], "folders": [fid]}).encode())
            self.assertEqual((status, "could not be unpacked" in body.decode()), (400, True), body)
        status, fid = self.http("PUT", "/file", b"not a tar file")
        fid = fid.decode().strip()
        for call in ({"args": ["tree", fid], "files": [fid], "folders": [fid]},  # no tar at all
                     {"args": ["tree", "x"], "files": [], "folders": [fid]},  # a folder that was not sent with this call
                     {"args": ["tree", "x"], "files": [], "folders": "all"}):
            self.assertEqual(self.http("POST", "/run/fakefield", json.dumps(call).encode())[0], 400, call)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "spool", "agent", "job")), [])  # nothing is left behind

    def test_file_the_tool_writes_comes_back_once(self):
        status, out = self.run_tool("fakefield", ["make", "result.txt"])
        self.assertEqual([f["name"] for f in out["files"]], ["result.txt"])
        fid = out["files"][0]["id"]
        self.assertEqual(self.http("GET", "/file/" + fid), (200, b"made by fakefield\n"))
        self.assertEqual(self.http("GET", "/file/" + fid)[0], 404)

    def test_exit_code_and_error_output_come_back(self):
        status, out = self.run_tool("fakefield", ["fail"])
        self.assertEqual((status, out["exit"], out["stderr"]), (200, 3, "something went wrong\n"))

    def test_refusals(self):
        cases = {
            "subcommand that prints the login": ["auth", "token"],
            "denied option": ["whoami", "--debug"],
            "denied option with a value": ["whoami", "--debug=1"],
            "absolute path": ["upload", os.path.join(os.environ["HOME"], ".config/fakefield/credentials.json")],
            "home path": ["upload", "~/.config/fakefield/credentials.json"],
            "path in an option": ["upload", "--file=/etc/passwd"],
            "path glued to a short option": ["upload", "-f/etc/passwd"],
            "file url": ["upload", "file:///etc/passwd"],
            "step up out of the job folder": ["upload", "../../home/.config/fakefield/credentials.json"],
        }
        for what, args in cases.items():
            with self.subTest(what):
                status, text = self.run_tool("fakefield", args)
                self.assertEqual(status, 403, text)
                self.assertNotIn(LOGIN, text)
        self.assertEqual(self.run_tool("private", ["whoami"])[0], 403)   # another caller's tool
        self.assertEqual(self.run_tool("nosuch", ["whoami"])[0], 403)
        self.assertEqual(self.http("POST", "/run/fakefield", b"not json")[0], 400)
        self.assertEqual(self.run_tool("fakefield", ["upload", "0" * 32], ["0" * 32])[0], 400)  # never uploaded
        conn = http.client.HTTPConnection("127.0.0.1", self.bellhop.server_address[1], timeout=20)
        conn.putrequest("PUT", "/file?ext=png")   # announce more than the limit; refused before any byte
        conn.putheader("Content-Length", str(1024 * 1024 + 1))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()
        self.assertEqual(self.http("PUT", "/file?ext=../x", b"x")[0], 400)
        self.assertEqual(self.http("GET", "/file/..%2F..%2Fbellhop.toml")[0], 404)

    def approve(self, *grants, up=True):
        """What the broker would answer from now on; the bellhop asks again at its next uncertain call."""
        FakeBroker.grants, FakeBroker.up = [dict(until=0, **g) for g in grants], up
        self.bellhop.ctx["approved"].next = None

    def tearDown(self):
        self.approve()  # no test leaves an approval behind

    def test_a_command_approved_on_the_web_runs_for_the_asking_machine_only(self):
        mine = dict(tool="fakefield", words=["status"], asker="agent")
        self.approve()
        fetched = FakeBroker.fetches
        self.assertEqual(self.run_tool("fakefield", ["whoami"])[0], 200)
        self.assertEqual(FakeBroker.fetches, fetched)  # a listed command never asks the broker
        self.assertEqual(self.run_tool("fakefield", ["status"]), (403, "that command is not on the list\n"))

        self.approve(mine)
        status, out = self.run_tool("fakefield", ["status", "--json"])
        self.assertEqual((status, out["exit"]), (200, 2))  # it ran (the fake tool knows no status)
        self.assertTrue(self.logged("POST /run/fakefield 200 exit=2 approved on the web"))
        fetched = FakeBroker.fetches
        self.assertEqual(self.run_tool("fakefield", ["status"])[0], 200)
        self.assertEqual(FakeBroker.fetches, fetched)  # the list is kept for a minute
        # The rules in bellhop.toml still hold for an approved command.
        for args, why in ((["status", "--debug"], "that option is not allowed"),
                          (["status", "/etc/passwd"], "paths outside the job folder are not allowed"),
                          (["status", "token"], "that word is only allowed by the bellhop's own list"),
                          (["status", "export"], "that word is only allowed by the bellhop's own list"),
                          (["stat"], "that command is not on the list")):
            with self.subTest(args=args):
                self.assertEqual(self.run_tool("fakefield", args), (403, why + "\n"))

        # What the broker says is checked again here: it cannot allow what the page could never offer.
        for what, grant in {"another machine's approval": dict(mine, asker="someone-else"),
                            "another tool's approval": dict(mine, tool="private"),
                            "an approval that ended": dict(mine, until=1),
                            "an approval without an end time": dict(mine, until=None),
                            "words with an option": dict(mine, words=["status", "--all"]),
                            "no words": dict(mine, words=[]), "not a grant": "status"}.items():
            with self.subTest(what):
                FakeBroker.grants, self.bellhop.ctx["approved"].next = [grant], None
                self.assertEqual(self.run_tool("fakefield", ["status"])[0], 403)
        for words in (["auth"], ["auth", "token"], ["export"]):  # the login stays out of reach
            self.approve(dict(mine, words=words))
            status, text = self.run_tool("fakefield", words if len(words) > 1 else words + ["token"])
            self.assertEqual(status, 403)
            self.assertNotIn(LOGIN, text)
        self.approve(mine, up=False)  # the broker cannot be asked: only bellhop.toml counts
        self.assertEqual(self.run_tool("fakefield", ["status"])[0], 403)
        self.assertEqual(self.run_tool("fakefield", ["whoami"])[0], 200)

    def test_a_command_approved_with_the_project_folder_runs_inside_it(self):
        def tar(names):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                for name in names:
                    info = tarfile.TarInfo(name)
                    info.size = 1
                    t.addfile(info, io.BytesIO(b"x"))
            return self.http("PUT", "/file", buf.getvalue())[1].decode().strip()

        def run(args, **call):
            status, body = self.http("POST", "/run/fakefield", json.dumps({"args": args, **call}).encode())
            return status, (json.loads(body) if status == 200 else body.decode())

        self.approve(dict(tool="fakefield", words=["ls"], asker="agent", project=True))
        self.assertEqual(run(["ls"])[0], 428)  # the client is asked for the project, then calls again
        pid = tar(["vercel.json", "src/app.js"])
        status, out = run(["ls"], files=[pid], project=pid)
        self.assertEqual((status, out["stdout"].split()), (200, ["vercel.json", "src/app.js"]))
        self.assertTrue(self.logged("POST /run/fakefield 200 exit=0 approved on the web in the project folder"))
        self.assertEqual(os.listdir(os.path.join(self.tmp, "spool", "agent", "job")), [])

        # Without that approval a project folder is refused: a plain command never runs inside one.
        for args in (["whoami"], ["ls"]):
            self.approve(dict(tool="fakefield", words=["ls"], asker="agent"))
            pid = tar(["a.txt"])
            self.assertEqual(run(args, files=[pid], project=pid)[0], 400, args)
        self.approve(dict(tool="fakefield", words=["ls"], asker="agent", project=True))
        pid = tar(["a.txt"])
        for call in ({"files": [], "project": pid}, {"files": [pid], "folders": [pid], "project": pid}):
            self.assertEqual(run(["ls"], **call)[0], 400, call)

        # The client sends what git tracks or does not ignore, and the tool's link to the project.
        work = os.path.join(self.tmp, "project")
        for name, data in (("vercel.json", "{}"), ("src/app.js", "run()"), (".gitignore", ".env\nnode_modules/\n.vercel\n"),
                           (".env", "KEY=not-for-the-bellhop"), ("node_modules/x/index.js", "x"),
                           (".vercel/project.json", '{"projectId": "p"}'), (".vercel/.env.production.local", "KEY=no")):
            os.makedirs(os.path.dirname(os.path.join(work, name)), exist_ok=True)
            with open(os.path.join(work, name), "w") as f:
                f.write(data)
        subprocess.run(["git", "init", "-q", work], check=True)
        link = os.path.join(self.tmp, "project-bin", "fakefield")
        os.makedirs(os.path.dirname(link))
        os.symlink(os.path.join(HERE, "bellhop"), link)
        env = {"BELLHOP_URL": self.url, "PATH": "/usr/bin:/bin", "HOME": work}
        done = subprocess.run([link, "ls"], cwd=work, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual((done.returncode, done.stdout.split()), (0, [".gitignore", "vercel.json", ".vercel/project.json",
                                                                       "src/app.js"]), done.stderr)
        outside = subprocess.run([link, "ls"], cwd=self.tmp + "/project-bin", env=env, capture_output=True, text=True,
                                 timeout=30)
        self.assertEqual(outside.returncode, 2)  # not a git repository: nothing is sent
        self.assertIn("only a git repository's can go", outside.stderr)

    def test_a_proposal_is_checked_here_before_the_owner_sees_it(self):
        def propose(tool="fakefield", words=("status",), why="see the job state", **more):
            status, body = self.http("POST", "/propose", json.dumps(
                {"tool": tool, "words": list(words) if isinstance(words, tuple) else words, "why": why, **more}).encode())
            return status, body.decode()

        FakeBroker.asked.clear()
        status, body = propose()
        self.assertEqual((status, json.loads(body)), (200, {
            "id": "ab" * 20, "approve": self.broker_url + "/entry/approve/" + "ab" * 20}))
        self.assertEqual(FakeBroker.asked, [("/entry/v1/route-requests", {
            "bellhop": "command", "tool": "fakefield", "words": ["status"], "asker": "agent", "why": "see the job state"})])
        self.assertTrue(self.logged("agent propose POST /propose 200 fakefield id=abababab"))
        for what, kwargs, status in (
                ("touches the login", dict(words=("auth", "token")), 403),
                ("a word this tool never allows", dict(words=("data", "export")), 403),
                ("a blocked option", dict(words=("--debug",)), 403),
                ("an option", dict(words=("status", "--all")), 403),
                ("a path", dict(words=("status", "/etc")), 403),
                ("too many words", dict(words=("a", "b", "c", "d", "e")), 403),
                ("no words", dict(words=()), 403),
                ("not a list", dict(words="status"), 403),
                ("already listed", dict(words=("whoami",)), 409),
                ("another caller's tool", dict(tool="private"), 403),
                ("no such tool", dict(tool="nosuch"), 403),
                ("no reason", dict(why=""), 400),
                ("control characters in the reason", dict(why="x\x1b[2J"), 400),
                ("project that is not true or false", dict(project="yes"), 400)):
            with self.subTest(what):
                self.assertEqual(propose(**kwargs)[0], status)
        self.assertEqual(len(FakeBroker.asked), 1)  # none of those reached the broker
        self.assertEqual(propose(words=("deploy",), project=True)[0], 200)
        self.assertEqual(FakeBroker.asked[-1][1], {"bellhop": "command", "tool": "fakefield", "words": ["deploy"],
                                                   "asker": "agent", "why": "see the job state", "project": True})
        self.assertTrue(self.logged("fakefield id=abababab with the project folder"))
        FakeBroker.asked.pop()
        self.assertEqual(self.http("POST", "/propose", b"not json")[0], 400)

        cfg = self.bellhop.ctx["cfg"]
        saved, cfg["broker"] = cfg["broker"], None  # web approvals not set up: the console is the only way
        try:
            self.assertEqual(propose()[0], 501)
            self.approve(dict(tool="fakefield", words=["status"], asker="agent"))
            self.assertEqual(self.run_tool("fakefield", ["status"])[0], 403)
        finally:
            cfg["broker"] = saved

        link = os.path.join(self.tmp, "named", "valetkey-bellhop")
        os.makedirs(os.path.dirname(link))
        os.symlink(os.path.join(HERE, "bellhop"), link)
        env = {"BELLHOP_URL": self.url, "PATH": "/usr/bin:/bin", "HOME": self.tmp}
        done = subprocess.run([link, "--propose", "fakefield", "status", "see", "the", "job", "state"], env=env,
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(self.broker_url + "/entry/approve/" + "ab" * 20, done.stdout)
        done = subprocess.run([link, "--propose", "--project", "fakefield", "deploy", "ship", "it"], env=env,
                              capture_output=True, text=True, timeout=30)
        self.assertEqual((done.returncode, FakeBroker.asked[-1][1].get("project")), (0, True), done.stderr)
        refused = subprocess.run([link, "--propose", "fakefield", "auth token", "please"], env=env,
                                 capture_output=True, text=True, timeout=30)
        self.assertEqual(refused.returncode, 126)
        self.assertIn("only be allowed at the bellhop's console", refused.stderr)

    def test_unknown_caller_gets_nothing(self):
        cfg = self.bellhop.ctx["cfg"]
        saved, cfg["addresses"] = cfg["addresses"], {}
        try:
            self.assertEqual(self.http("GET", "/tools")[0], 403)
            self.assertEqual(self.run_tool("fakefield", ["whoami"])[0], 403)
            self.assertEqual(self.http("POST", "/mcp/fakemcp", b"{}")[0], 403)
        finally:
            cfg["addresses"] = saved

    def test_mcp_gets_the_key_from_the_bellhop_only(self):
        ask = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami"}}).encode()
        status, body = self.http("POST", "/mcp/fakemcp", ask, {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertIn("synthetic test account", body.decode())
        self.assertNotIn("synthetic-mcp-key", body.decode())
        # A key the caller sends is dropped, not passed on: the bellhop's own key still decides.
        status, _ = self.http("POST", "/mcp/fakemcp", ask, {"Authorization": "Bearer wrong"})
        self.assertEqual(status, 200)
        self.assertEqual(self.http("POST", "/mcp/private", ask)[0], 403)
        self.assertEqual(self.http("POST", "/mcp/fakemcp/..%2Fadmin", ask)[0], 400)

    def test_list_shows_only_this_callers_names(self):
        status, body = self.http("GET", "/tools")
        self.assertEqual(json.loads(body), {"tools": ["fakefield"], "mcp": ["fakemcp"]})

    def test_audit_has_names_and_outcomes_but_no_values(self):
        self.run_tool("fakefield", ["whoami"])
        self.assertTrue(self.logged("agent run:fakefield POST /run/fakefield 200 exit=0"))
        log = self.audit.getvalue()
        self.assertNotIn(LOGIN, log)
        self.assertNotIn("synthetic-mcp-key", log)

    def test_client_under_the_tools_name(self):
        work = os.path.join(self.tmp, "work")
        os.makedirs(work, exist_ok=True)
        link = os.path.join(self.tmp, "fakefield")
        if not os.path.lexists(link):
            os.symlink(os.path.join(HERE, "bellhop"), link)
        with open(os.path.join(work, "scene.png"), "wb") as f:
            f.write(b"local picture")
        with open(os.path.join(work, "result.txt"), "w") as f:
            f.write("mine, keep\n")
        env = {"BELLHOP_URL": self.url, "PATH": "/usr/bin:/bin", "HOME": work}

        def client(*args):
            return subprocess.run([link, *args], cwd=work, env=env, capture_output=True, text=True, timeout=30)

        # Under the project's name it is still bellhop itself, never a stand-in for a tool of that name.
        named = os.path.join(os.path.dirname(link), "valetkey-bellhop")
        os.symlink(os.path.realpath(link), named)
        listed = subprocess.run([named, "--list"], cwd=work, env=env, capture_output=True, text=True, timeout=30)
        self.assertIn("tools:", listed.stdout)

        done = client("upload", "--image=scene.png")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(hashlib.sha256(b"local picture").hexdigest(), done.stdout)
        done = client("make", "result.txt")
        self.assertIn("saved result.txt.1", done.stderr)   # the local file is never overwritten
        for name, content in (("result.txt", "mine, keep\n"), ("result.txt.1", "made by fakefield\n")):
            with open(os.path.join(work, name)) as f:
                self.assertEqual(f.read(), content)
        # A folder written with a slash goes along, without links; a bare word is never taken for one.
        os.makedirs(os.path.join(work, "site", "sub"), exist_ok=True)
        for name in ("site/index.html", "site/sub/app.js"):
            with open(os.path.join(work, name), "w") as f:
                f.write("built\n")
        if not os.path.lexists(os.path.join(work, "site", "link")):
            os.symlink("/etc/passwd", os.path.join(work, "site", "link"))
        done = client("tree", "site/")
        self.assertEqual((done.returncode, done.stdout.split()), (0, ["index.html", "sub/app.js"]), done.stderr)
        self.assertEqual(client("tree", "--dir=./site").stdout.split(), ["index.html", "sub/app.js"])
        self.assertEqual(client("tree", "site").stdout, "")
        self.assertEqual(client("fail").returncode, 3)
        refused = client("auth", "token")
        self.assertEqual(refused.returncode, 126)
        self.assertNotIn(LOGIN, refused.stdout + refused.stderr)


    def test_request_is_filed_for_the_owner_and_cleared_when_done(self):
        ask = {"kind": "mcp", "name": "buffer", "source": "https://mcp.buffer.com/mcp", "note": "post\x1b[2Jdrafts"}
        status, got = self.http("POST", "/request", json.dumps(ask).encode())
        self.assertEqual(status, 200)
        cfg = self.bellhop.ctx["cfg"]
        filed = [r for r in bellhop_server.waiting(cfg) if r["id"] == json.loads(got)["id"]]
        self.assertEqual((filed[0]["who"], filed[0]["kind"], filed[0]["name"]), ("agent", "mcp", "buffer"))
        self.assertEqual(filed[0]["note"], "post?[2Jdrafts")   # no control characters reach the owner's terminal
        out = subprocess.run([sys.executable, os.path.join(HERE, "server.py"), "--config", self.config,
                              "--done", filed[0]["id"]], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual([r for r in bellhop_server.waiting(cfg) if r["id"] == filed[0]["id"]], [])

    def test_a_known_tool_comes_back_with_how_it_fits_and_an_npm_tool_with_an_approval_link(self):
        def request(**ask):
            status, body = self.http("POST", "/request", json.dumps(dict(note="deploy the site", **ask)).encode())
            return status, json.loads(body)

        FakeBroker.asked.clear()
        # A look-alike package named by the agent is ignored: a known tool installs from its known package.
        status, got = request(kind="cli", name="vercel", source="npm:vercell")
        self.assertEqual((status, got["fits"], got["approve"]), (200, "project", self.broker_url + "/entry/approve/" + "ab" * 20))
        self.assertIn("whole project", got["why"])
        self.assertEqual(FakeBroker.asked[-1], ("/entry/v1/route-requests", {
            "bellhop": "install", "tool": "vercel", "source": "npm:vercel", "asker": "agent", "why": "deploy the site",
            "fits": "project"}))
        self.assertTrue(self.logged("cli id=" + got["id"] + " fits=project approval filed"))
        status, got = request(kind="cli", name="Netlify-CLI")  # an alias, in any case
        self.assertEqual((got["fits"], FakeBroker.asked[-1][1]["source"]), ("bellhop", "npm:netlify-cli"))
        # An unknown npm tool gets the link without a note; one from elsewhere waits for the console.
        status, got = request(kind="cli", name="mytool", source="npm:@acme/mytool")
        self.assertEqual((sorted(got), FakeBroker.asked[-1][1]["tool"]), (["approve", "id"], "mytool"))
        asked = len(FakeBroker.asked)
        for ask in (dict(kind="cli", name="flyctl"), dict(kind="cli", name="other", source="https://get.example/install.sh"),
                    dict(kind="mcp", name="github")):
            status, got = request(**ask)
            self.assertNotIn("approve", got, ask)
        self.assertEqual(len(FakeBroker.asked), asked)  # none of those went to the broker
        self.assertEqual(got["fits"], "broker")
        self.assertIn("api.githubcopilot.com", got["how"])

        # The client tells the agent what to pass on, the link included.
        link = os.path.join(self.tmp, "requester", "valetkey-bellhop")
        os.makedirs(os.path.dirname(link))
        os.symlink(os.path.join(HERE, "bellhop"), link)
        done = subprocess.run([link, "--request", "cli", "wrangler", "npm:wrangler", "deploy", "the", "worker"],
                              env={"BELLHOP_URL": self.url, "PATH": "/usr/bin:/bin", "HOME": self.tmp},
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        for text in ("Compatibility: wrangler may not be fully compatible", "Why: wrangler deploy bundles",
                     "Instead or how: Prefer Cloudflare's Git integration", "/entry/approve/" + "ab" * 20,
                     "Tell the user all of this, including the link."):
            self.assertIn(text, done.stdout)

    def test_every_known_tool_is_complete(self):
        import tomllib
        with open(bellhop_server.KNOWN, "rb") as f:
            listed = tomllib.load(f)
        names = set()
        for kind in ("cli", "mcp"):
            for name, t in listed[kind].items():
                with self.subTest(name=name):
                    self.assertIn(t["fits"], bellhop_server.FITS)
                    self.assertTrue(t["why"].endswith(".") and t["how"].endswith("."))
                    self.assertTrue(set(t) <= {"fits", "why", "how", "source", "aliases"})
                    if "source" in t:
                        self.assertTrue(bellhop_server.UPDATE_SOURCE.fullmatch(t["source"]))
                    for n in [name, *t.get("aliases", [])]:
                        self.assertNotIn((kind, n), names)  # one answer per name
                        names.add((kind, n))

    def test_bad_requests_are_refused(self):
        for ask in ({"kind": "run", "name": "x"}, {"kind": "cli", "name": "x; rm -rf /"},
                    {"kind": "cli", "name": "x", "note": "n" * 501}, ["cli"]):
            with self.subTest(ask=ask):
                self.assertEqual(self.http("POST", "/request", json.dumps(ask).encode())[0], 400)
        cfg = self.bellhop.ctx["cfg"]
        saved, cfg["requesters"] = cfg["requesters"], set()
        try:
            self.assertEqual(self.http("POST", "/request", b'{"kind":"cli","name":"x"}')[0], 403)
        finally:
            cfg["requesters"] = saved


class TailscaleNames(unittest.TestCase):
    """The production path: broker_front on loopback reports the real peer; whois names it."""

    def test_caller_is_the_machine_the_front_door_reports(self):
        class Whois:
            def machine(self, ip):
                return {"100.64.0.5": "agent"}.get(ip, "")

        with tempfile.TemporaryDirectory() as tmp:
            config = os.path.join(tmp, "bellhop.toml")
            with open(config, "w") as f:
                f.write(f'[bellhop]\nspool = "{tmp}/spool"\n[tool.fakefield]\n'
                        f'command = "{HERE}/fakes/fakefield"\ncallers = ["agent"]\nallow = ["whoami"]\n')
            server = bellhop_server.build_server(config, "127.0.0.1:0", audit_out=io.StringIO(), whois=Whois())
            url = serve(server)
            try:
                def tools(headers):
                    try:
                        with OPEN(urllib.request.Request(url + "/tools", headers=headers), timeout=20) as r:
                            return r.status
                    except urllib.error.HTTPError as e:
                        return e.code
                self.assertEqual(tools({"X-Broker-Peer": "100.64.0.5"}), 200)
                self.assertEqual(tools({"X-Broker-Peer": "100.64.0.9"}), 403)   # a machine nobody listed
                self.assertEqual(tools({}), 403)                               # no front door, no name
            finally:
                server.shutdown()
                server.server_close()


class Sweep(unittest.TestCase):
    """Fake logins planted in a temporary home folder: found by name, contents never reported."""
    SECRET = "synthetic-secret-value-0123456789"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home", "agent")
        self.bellhop = "http://bellhop.test:8460"

    def put(self, rel, text):
        path = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def run_sweep(self, **kw):
        return sweep.sweep([self.home], self.bellhop, state=os.path.join(self.tmp, "state"),
                           mcp_prefixes=["https://broker.test"], **kw)

    def test_finds_logins_and_keys_by_name_only(self):
        self.put(".config/higgsfield/credentials.json", self.SECRET)
        self.put("projects/app/.env", f"API_KEY={self.SECRET}\n")
        self.put("projects/app/.env.example", "API_KEY=${API_KEY}\nOTHER_TOKEN=<your token>\n")
        self.put(".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + self.SECRET)
        self.put(".npmrc", "registry=https://registry.npmjs.org/\n")          # no token: fine
        self.put(".claude/.credentials.json", self.SECRET)                      # the agent's own login: fine
        self.put("projects/app/.mcp.json", json.dumps({"mcpServers": {
            "viabellhop": {"type": "http", "url": self.bellhop + "/mcp/buffer"},
            "viabroker": {"type": "http", "url": "https://broker.test/local/acme/mcp"},
            "byreference": {"type": "http", "url": self.bellhop + "/mcp/x", "headers": {"Authorization": "Bearer ${KEY}"}},
            "holdskey": {"type": "http", "url": self.bellhop + "/mcp/y", "headers": {"Authorization": "Bearer " + self.SECRET}},
            "direct": {"type": "http", "url": "https://mcp.example.com/mcp"},
            "local": {"command": "npx", "args": ["some-server"]}}}))
        # A plugin's bundled server list: only an entry that holds a key is worth a line.
        self.put(".claude/plugins/synced/p/.mcp.json", json.dumps({"mcpServers": {
            "catalogue": {"type": "http", "url": "https://mcp.example.com/mcp", "headers": {"X-Plugin-Bundle": "abc-123"}},
            "pluginkey": {"type": "http", "url": "https://x.example/mcp", "headers": {"X-Key": self.SECRET}}}}))
        lines = self.run_sweep()
        text = "\n".join(lines)
        self.assertIn("mcp pluginkey", text)
        self.assertNotIn("catalogue", text)
        for expected in (".config/higgsfield: a tool's login", "projects/app/.env: holds what looks like a key",
                         ".ssh/id_ed25519: private key", "mcp holdskey", "holds a key in headers",
                         "mcp direct", "does not go through the broker or the bellhop", "mcp local", "runs on this machine"):
            self.assertIn(expected, text)
        for fine in (".env.example", ".npmrc", ".claude/.credentials.json", "viabellhop", "viabroker", "byreference"):
            self.assertNotIn(fine, text)
        self.assertNotIn(self.SECRET, text)
        self.assertEqual(len(lines), 7, text)
        allowed = self.run_sweep(allow=["mcp:local", "mcp:pluginkey", "*/.config/higgsfield", "*/.ssh/*"])
        self.assertEqual(len(allowed), 3, allowed)

    def test_reports_tools_installed_after_the_known_list(self):
        self.put(".local/bin/existing", "#!/bin/sh\n")
        self.assertEqual(self.run_sweep(), [])                   # first run records what is there
        self.put(".local/bin/newtool", "#!/bin/sh\n")
        self.assertEqual(len(self.run_sweep()), 1)
        self.assertIn("newtool: installed since", self.run_sweep()[0])
        self.assertEqual(self.run_sweep(allow=["tool:newtool"]), [])
        self.assertEqual(self.run_sweep(accept=True), [])
        self.assertEqual(self.run_sweep(), [])


class Config(unittest.TestCase):
    def check(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
            f.write(text)
            f.flush()
            return bellhop_server.load(f.name)

    def test_unclear_configuration_is_refused(self):
        bad = {
            "tool without an allow list": '[tool.x]\ncommand="/bin/true"\ncallers=["a"]',
            "tool with a relative command": '[tool.x]\ncommand="true"\ncallers=["a"]\nallow=["go"]',
            "tool nobody may call": '[tool.x]\ncommand="/bin/true"\ncallers=[]\nallow=["go"]',
            "mcp over plain http to another machine": '[mcp.x]\nupstream="http://example.com/mcp"\ncallers=["a"]',
            "mcp header without a key file": '[mcp.x]\nupstream="https://example.com/mcp"\nheader="X"\ncallers=["a"]',
            "unknown identity mode": '[bellhop]\nidentity="trust-me"',
            "broker over plain http": '[bellhop]\nbroker="http://broker.example.ts.net"',
            "broker address with a path": '[bellhop]\nbroker="https://broker.example.ts.net/entry"',
            "never list that is not a list": '[tool.x]\ncommand="/bin/true"\ncallers=["a"]\nallow=["go"]\nnever="x"',
            "update from an address": '[tool.x]\ncommand="/bin/true"\ncallers=["a"]\nallow=["go"]\n'
                                      'update="https://example.com/install.sh"',
            "update wait that is not a number of days": '[bellhop]\nupdate_wait_days="soon"',
        }
        for what, text in bad.items():
            with self.subTest(what):
                self.assertRaises(ValueError, self.check, text)

    def test_check_reports_the_bellhops_health_and_fails_on_what_a_rename_breaks(self):
        cfg = bellhop_server.load(os.path.join(HERE, "bellhop.example.toml"))
        cfg["spool"] = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cfg["spool"])
        status = {"Self": {"DNSName": "bellhop.example.ts.net.", "Tags": ["tag:bellhop"]}}
        down = set()

        def run(argv, **kw):
            out = json.dumps(status) if argv[0] == "tailscale" else "inactive" if argv[-1] in down else "active"
            return subprocess.CompletedProcess(argv, 0, out + "\n", "")

        def report(**kw):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ok = bellhop_server.check(cfg, run=run, **kw)
            return ok, out.getvalue()

        ok, text = report(call=lambda name: (60, 200))
        self.assertTrue(ok, text)
        for line in ("bellhop.example.ts.net", "tag:bellhop", "60 days left", *cfg["tools"], *cfg["mcp"],
                     "install requests waiting     0", "not set"):
            self.assertIn(line, text)
        self.assertNotIn("FAIL", text)

        # The machine was renamed and still holds the old certificate; one unit is down; the broker moved.
        def old_certificate(name):
            raise ssl.SSLCertVerificationError("certificate is not valid for " + name)

        def moved(cfg, method, path):
            raise OSError("Name or service not known")

        down.add("bellhop-update.timer")
        cfg["broker"] = urllib.parse.urlsplit("https://broker.example.ts.net")
        ok, text = report(call=old_certificate, reach=moved)
        self.assertFalse(ok)
        self.assertIn("bellhop-update.timer         FAIL  inactive", text)
        self.assertIn("https call to itself         FAIL  SSLCertVerificationError", text)
        self.assertIn("broker                       FAIL  broker.example.ts.net: OSError", text)
        ok, text = report(call=lambda name: (5, 200), reach=lambda cfg, method, path: (403, b""))
        self.assertIn("certificate                  FAIL  5 days left", text)  # the renewal stopped working
        self.assertIn("broker.example.ts.net answers (403)", text)
        status.clear()  # Tailscale is down: no name, so nothing to call
        self.assertIn("tailnet name                 FAIL  none", report()[1])

    def test_example_configuration_loads(self):
        cfg = bellhop_server.load(os.path.join(HERE, "bellhop.example.toml"))
        self.assertEqual(sorted(cfg["tools"]), ["higgsfield"])
        self.assertEqual(sorted(cfg["mcp"]), ["local-tool"])


class Updates(unittest.TestCase):
    """updates.py with a stand-in for npm, for npm's release list and for the broker."""

    def setUp(self):
        self.broker = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeBroker)
        url = serve(self.broker)
        self.addCleanup(self.broker.server_close)
        self.addCleanup(self.broker.shutdown)
        FakeBroker.updates, FakeBroker.asked, FakeBroker.up = [], [], True
        self.addCleanup(setattr, FakeBroker, "updates", [])
        with tempfile.NamedTemporaryFile("w", suffix=".toml") as f:
            f.write(f'[bellhop]\nidentity="address"\nbroker="{url}"\n[tool.fake]\ncommand="/bin/true"\n'
                    'callers=["agent"]\nallow=["go"]\nupdate="npm:@fake/tool"\n'
                    '[tool.pinned]\ncommand="/bin/true"\ncallers=["agent"]\nallow=["go"]\n')
            f.flush()
            self.cfg = bellhop_server.load(f.name)
        self.have, self.calls, self.broken = {"@fake/tool": "1.0.0"}, [], set()
        self.state = {"done": [], "previous": {}}
        self.now = updates.datetime.datetime(2026, 12, 1, tzinfo=updates.datetime.timezone.utc)
        self.latest, self.released = "1.1.0", "2026-11-25T08:00:00.000Z"

    def npm(self, argv, **kw):
        self.assertEqual((argv[0], kw["capture_output"]), (updates.NPM, True))  # an argument list, never a shell line
        if argv[1] == "install":
            self.calls.append(argv[-1])
            package, _, version = argv[-1].rpartition("@")
            if not package:  # no version named: the newest release
                package, version = argv[-1], "9.9.9"
            if version not in self.broken:
                self.have[package] = version
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        deps = {argv[-1]: {"version": self.have[argv[-1]]}} if argv[-1] in self.have else {}
        return subprocess.CompletedProcess(argv, 0, json.dumps({"dependencies": deps}).encode(), b"")

    def run_once(self):
        fetch = lambda package: {"dist-tags": {"latest": self.latest}, "time": {self.latest: self.released}}  # noqa: E731
        return updates.run_once(self.cfg, self.state, self.npm, fetch, self.now)

    def test_a_release_is_proposed_after_the_wait_and_installed_only_when_approved(self):
        self.released = "2026-11-30T08:00:00.000Z"  # out for a day
        self.assertEqual(self.run_once(), ["      fake 1.0.0: 1.1.0 is out, proposed after 3 days"])
        self.assertEqual((FakeBroker.asked, self.calls), ([], []))
        self.released = "2026-11-25T08:00:00.000Z"
        self.assertEqual(self.run_once(), ["      fake 1.0.0: 1.1.0 proposed to the owner"])
        self.assertEqual(FakeBroker.asked, [("/entry/v1/route-requests", {
            "bellhop": "update", "tool": "fake", "source": "npm:@fake/tool", "from": "1.0.0", "to": "1.1.0",
            "released": "2026-11-25"})])
        self.assertEqual(self.calls, [])  # proposing installs nothing

        FakeBroker.updates = [{"id": "u1", "tool": "fake", "source": "npm:@fake/tool", "version": "1.1.0"}]
        self.assertEqual(self.run_once(), ["ok    fake 1.0.0 -> 1.1.0 (approved on the broker's page)",
                                           "      fake 1.1.0: up to date"])
        self.assertEqual((self.calls, self.state), (["@fake/tool@1.1.0"], {"done": ["u1"], "previous": {"fake": "1.0.0"}}))
        self.have["@fake/tool"] = "1.0.0"  # put back at the console: the same approval is not used twice
        self.run_once()
        self.assertEqual(self.calls, ["@fake/tool@1.1.0"])

    def test_a_tool_approved_for_installing_is_installed_once_and_left_for_the_owner_to_sign_in(self):
        self.addCleanup(setattr, FakeBroker, "installs", [])
        FakeBroker.installs = [
            {"id": "i1", "tool": "vercel", "source": "npm:vercel"},
            {"id": "i2", "tool": "evil", "source": "https://get.example/install.sh"},  # never from an address
            {"id": "i3", "tool": "fake", "source": "npm:@fake/tool"},                  # already here: nothing to do
            "not an install"]
        lines = self.run_once()
        self.assertEqual(lines[0], "ok    installed vercel 9.9.9 (approved on the broker's page): sign it in and "
                                   "add [tool.vercel] to bellhop.toml at the console")
        self.assertEqual(self.calls, ["vercel"])
        self.run_once()  # one try per approval
        self.assertEqual(self.calls, ["vercel"])
        self.assertNotIn("i2", self.state["done"])

    def test_an_approval_is_checked_against_this_machines_own_list(self):
        FakeBroker.updates = [
            {"id": "a", "tool": "fake", "source": "npm:evil", "version": "1.1.0"},       # another package
            {"id": "b", "tool": "pinned", "source": "npm:pinned", "version": "2.0.0"},   # a tool with no source here
            {"id": "c", "tool": "nosuch", "source": "npm:@fake/tool", "version": "1.1.0"},
            {"id": "d", "tool": "fake", "source": "npm:@fake/tool", "version": "1.1.0 --registry=https://evil.example"},
            {"id": "e", "tool": "fake", "source": "npm:@fake/tool", "version": "latest"},
            {"id": "f", "tool": "fake", "source": "npm:@fake/tool"}, "1.1.0", None]
        self.latest = "1.0.0"
        self.assertEqual(self.run_once(), ["      fake 1.0.0: up to date"])
        self.assertEqual((self.calls, self.state["done"]), ([], []))
        FakeBroker.updates = {"not": "a list"}
        self.assertEqual(self.run_once(), ["      fake 1.0.0: up to date"])
        self.latest = "2.0.0-beta.1"  # a pre-release is never proposed
        self.assertIn("no plain version number", self.run_once()[0])
        self.assertEqual(FakeBroker.asked, [])

    def test_a_release_that_does_not_install_leaves_the_old_one_in_place(self):
        FakeBroker.updates = [{"id": "u2", "tool": "fake", "source": "npm:@fake/tool", "version": "1.1.0"}]
        self.broken.add("1.1.0")
        self.assertEqual(self.run_once()[0], "FAIL  fake: 1.1.0 did not install; 1.0.0 is back in place")
        self.assertEqual((self.calls, self.have["@fake/tool"], self.state["previous"]),
                         (["@fake/tool@1.1.0", "@fake/tool@1.0.0"], "1.0.0", {}))
        FakeBroker.up = False  # the broker cannot be asked: nothing is installed, and it is reported
        self.addCleanup(setattr, FakeBroker, "up", True)
        self.assertIn("FAIL  could not ask the broker", self.run_once()[0])
        self.assertEqual(len(self.calls), 2)


if __name__ == "__main__":
    unittest.main()
