"""Synthetic Actions responses and simulated time. No agent login or external network."""
import contextlib
import io
import json
import runpy
import unittest
from unittest.mock import Mock, patch

from broker import broker_read
from broker.brokerlib import github, inbox
from broker.brokerlib.approvals import Refused
from broker.tests import test_github

SHA = "a" * 40
REPO = "demo/widget"
REF = dict(number=4, state="open", head={"sha": SHA}, title="must never appear")
RERUN = dict(op="run rerun", number=15, sha=SHA, attempt=2, repo=REPO)


def run(conclusion="failure", **updates):
    row = dict(id=15, head_sha=SHA, run_attempt=2, workflow_id=16, status="completed",
               conclusion=conclusion, name="must never appear", html_url="must never appear")
    return {**row, **updates}


def runs(*rows):
    return dict(total_count=len(rows), workflow_runs=list(rows))


def response(doc, status=200):
    result = Mock(status=status)
    result.read.return_value = json.dumps(doc).encode()
    return result


class Actions(test_github.GithubFixture):
    def setUp(self):
        super().setUp()
        self.routes.write_text(self.routes.read_text().replace('"github-ci"', '"github-ci","github-rerun"'))
        self.route = self.store.policy()[0].api["octo"]
        self.handler = Mock(command="POST", client_address=("127.0.0.1", 1), headers={})
        self.handler.server.ctx = dict(now=lambda: self.now, cache=Mock(), minted=Mock(),
                                       entry_url="http://127.0.0.1:9", loopback_secret="synthetic")
        self.handler.server.ctx["cache"].peek.return_value = "synthetic-test-key"
        self.tokens = self.handler.server.ctx["minted"]
        self.tokens.token.return_value = "synthetic-test-token"
        self.conn = self.enterContext(patch.object(broker_read, "direct_conn")).return_value

    def call(self, **fields):
        self.handler.read_body.return_value = json.dumps({"repo": REPO, **fields}).encode()
        broker_read.Handler.api(self.handler, "builder", self.route, "/github", "")

    def snapshot(self, *docs, op="pr checks", number=4):
        self.conn.getresponse.side_effect = [response(d) for d in docs]
        self.call(op=op, number=number)
        self.handler.send_json.assert_called_once()
        status, body = self.handler.send_json.call_args.args
        self.assertEqual(status, 200)
        self.assertNotIn("must never appear", json.dumps(body))
        return body

    def test_follow_head(self):
        snap = self.snapshot(REF, runs(run("success")), {**REF, "head":{"sha":"b"*40}})
        self.assertEqual(snap, {"state":"changed", "runs":[]})
        self.assertEqual([c.args[1] for c in self.conn.request.call_args_list],
                         ["/repos/demo/widget/pulls/4", f"/repos/demo/widget/actions/runs?head_sha={SHA}&per_page=100",
                          "/repos/demo/widget/pulls/4"])
        self.assertEqual([c.kwargs["github"]["permissions"] for c in self.tokens.token.call_args_list],
                         [{"pull_requests":"read"}, {"actions":"read"}, {"pull_requests":"read"}])

    def test_states(self):
        for state, rows in (("pending", []), ("pending", [run(None, status="queued")]),
                            ("skipped", [run("skipped")]), ("passed", [run("success")]),
                            ("failed", [run("success"), run("timed_out", id=16)])):
            self.handler.reset_mock()
            self.assertEqual(self.snapshot(REF, runs(*rows), REF)["state"], state)
        self.handler.reset_mock()
        self.assertEqual(self.snapshot({**REF, "state":"closed"})["state"], "closed")

    def test_incomplete_and_wrong_commit(self):
        for report in ({**runs(run("success")), "total_count":101}, runs(run(head_sha="b"*40)),
                       {**runs(run("success")), "total_count":True}, runs(run("success", status="queued")),
                       runs(run("must never appear")), runs(run(id=True)), runs(run(), run())):
            self.conn.getresponse.side_effect = [response(REF), response(report), response(REF)]
            self.call(op="pr checks", number=4)
            self.assertEqual(self.handler.deny.call_args.args[2], 502)
            self.handler.send_json.assert_not_called()

    def test_diagnostics(self):
        jobs = dict(total_count=1, jobs=[dict(id=19, name="must never appear", conclusion="failure",
                    steps=[dict(number=3, name="must never appear", conclusion="failure")])])
        snap = self.snapshot(run(), jobs, op="run checks", number=15)
        self.assertEqual(snap["runs"][0]["failed_jobs"], [dict(id=19, conclusion="failure", steps=[3])])
        self.assertEqual(self.conn.request.call_args.args[1],
                         "/repos/demo/widget/actions/runs/15/attempts/2/jobs?per_page=100")

    def test_permissions(self):
        for bundles, data in ((["github-ci"], RERUN), (["github-rerun"], RERUN),
                              (["github-ci"], dict(op="pr checks", number=4, repo=REPO)),
                              (["github-read"], dict(op="run checks", number=4, repo=REPO))):
            self.route.github_bundles = bundles
            self.call(**data)
            self.assertEqual(self.handler.deny.call_args.args[2], 403)
        self.conn.request.assert_not_called()
        self.tokens.token.assert_not_called()

    def approval(self, req, timeout):
        body = json.loads(req.data)
        body.pop("peer")
        outcome = self.rpc("builder", "github-authorize", body=body)
        return contextlib.nullcontext(response(outcome))

    def test_rerun_approval_through_dispatch(self):
        with patch.object(broker_read.NO_PROXY, "open", side_effect=self.approval):
            self.call(**RERUN)
            status, pending = self.handler.send_json.call_args.args
            self.assertEqual(status, 202)
            self.conn.request.assert_not_called()
            page = inbox.render(dict(prefix="/entry", page_token="synthetic"), self.token, self.owner("inbox"))
            self.assertIn("failed jobs and dependents · run 15 · attempt 2", page)
            self.assertIn("trigger deployments", page)
            self.assertIn("Approve once", page)
            self.assertIn("One use within an hour", page)
            self.assertIn("<dt>Repository</dt><dd><code>demo/widget</code>", page)
            self.assertNotIn("Approve for 1 hour", page)
            self.assertIn(SHA, page)
            self.owner("approve", id=pending["id"])
            for change in (dict(attempt=3), dict(number=16), dict(sha="b"*40)):
                self.call(**{**RERUN, **change})
                self.assertEqual(self.handler.send_json.call_args.args[0], 202)
            self.conn.request.assert_not_called()
            self.conn.getresponse.side_effect = [response(run()), response({}, 201)]
            self.call(**RERUN)
            self.assertEqual(self.handler.send_json.call_args.args[1]["state"], "requested")
            self.assertEqual(self.tokens.token.call_args.kwargs["github"]["permissions"], {"actions":"write"})
            self.assertEqual(self.conn.request.call_args.args[:2],
                             ("POST", "/repos/demo/widget/actions/runs/15/rerun-failed-jobs"))
            self.assertEqual(json.loads(self.conn.request.call_args.args[2]), {"enable_debug_logging":False})
            self.call(**RERUN)
            self.assertEqual(self.handler.send_json.call_args.args[0], 202)
            self.assertEqual(self.conn.request.call_count, 2)

    def test_lost_rerun_response_consumes_approval(self):
        with patch.object(broker_read.NO_PROXY, "open", side_effect=self.approval):
            self.call(**RERUN)
            original = self.handler.send_json.call_args.args[1]["id"]
            self.owner("approve", id=original)
            self.conn.getresponse.side_effect = [response(run()), TimeoutError()]
            self.call(**RERUN)
            self.assertEqual(self.handler.deny.call_args.args[2], 502)
            self.assertEqual(self.agent("status", id=original)["state"], "completed")
            self.call(**RERUN)
            status, new = self.handler.send_json.call_args.args
            self.assertEqual(status, 202)
            self.assertNotEqual(new["id"], original)
            self.assertEqual([c.args[0] for c in self.conn.request.call_args_list], ["GET", "POST"])

    def test_stale_approval_cannot_dispatch(self):
        for row in (run(run_attempt=3), run(head_sha="b"*40), run("success"), run(None, status="in_progress")):
            self.conn.reset_mock()
            self.conn.getresponse.return_value = response(row)
            github.serve(self.handler, "builder", self.route, "/github", "", json.dumps(RERUN).encode(),
                         lambda *a, **k: self.conn, lambda *a: {"state":"authorized"})
            self.assertEqual(self.handler.deny.call_args.args[2], 409)
            self.conn.request.assert_called_once()
            self.assertEqual(self.conn.request.call_args.args[0], "GET")

    def test_denial(self):
        fields = dict(number=15, sha=SHA, attempt=2)
        pending = self.authorize("rerun", **fields)
        self.owner("reject", id=pending["id"])
        with self.assertRaises(Refused):
            self.authorize("rerun", **fields)


class Watch(unittest.TestCase):
    def setUp(self):
        self.fn = runpy.run_path("client/broker")["github_command"]
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.clock = Mock()
        self.now = 0
        self.clock.monotonic.side_effect = lambda: self.now
        self.clock.sleep.side_effect = lambda seconds: setattr(self, "now", self.now + seconds)
        self.call = Mock()
        self.enterContext(patch.dict(self.fn.__globals__, call=self.call, time=self.clock,
                                     _broker_url=lambda: "https://broker.invalid"))
        self.flags = ["-R", REPO, "--route", "octo"]

    def events(self):
        return [json.loads(line)["event"] for line in self.output.getvalue().splitlines()]

    @staticmethod
    def sample(state, head=SHA, attempt=2):
        conclusion = {"failed": "failure", "passed": "success"}.get(state)
        records = [dict(id=15, attempt=attempt, conclusion=conclusion)] if conclusion else []
        return 200, json.dumps(dict(state=state, head_sha=head, runs=records))

    def test_watch_changes_until_stable(self):
        records = [("failed", SHA), ("failed", SHA), ("passed", SHA), ("pending", "b"*40),
                   ("passed", "b"*40), ("passed", "b"*40)]
        self.call.side_effect = [self.sample(s, h) for s, h in records]
        self.fn(self.flags + ["pr", "watch", "4"])
        self.assertEqual(self.events(), ["failed", "confirming", "pending", "confirming", "passed"])
        for c in self.call.call_args_list:
            self.assertEqual(c.args[2], dict(op="pr checks", repo=REPO, number=4))

    def test_stops(self):
        for state, code in (("failed", 1), ("closed", 3), ("pending", 124)):
            self.call.return_value = self.sample(state)
            with self.assertRaises(SystemExit) as exc:
                self.fn(self.flags + ["pr","watch","4","--exit-on-failure","--interval","30","--timeout","65"])
            self.assertEqual(exc.exception.code, code)
        self.assertEqual(self.events(), ["failed", "closed", "pending", "timeout"])

    def test_outage_and_permission_loss(self):
        self.call.side_effect = [(503,""), self.sample("pending"), (403,"")]
        with self.assertRaises(SystemExit) as exc:
            self.fn(self.flags + ["run", "watch", "15"])
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("403", self.err.getvalue())
        self.assertEqual(self.events(), ["unavailable", "pending"])
        self.assertEqual(self.call.call_count, 3)

    def test_alert_once_per_attempt_even_after_outage(self):
        self.call.side_effect = [self.sample("failed"), (503, ""), self.sample("failed"),
                                 self.sample("failed", attempt=3), self.sample("passed", attempt=4),
                                 self.sample("passed", attempt=4)]
        self.fn(self.flags + ["run", "watch", "15"])
        self.assertEqual(self.err.getvalue().count("run checks 15"), 2)
        self.assertEqual(self.err.getvalue().count("attempt 2"), 1)
        self.assertIn("attempt 3", self.err.getvalue())
        self.assertEqual(self.events()[-1], "passed")

    def test_outage_resets_confirmation_and_retries_are_bounded(self):
        self.call.side_effect = [self.sample("passed"), (429, ""), self.sample("passed"),
                                 (503, ""), (503, ""), (503, "")]
        with self.assertRaises(SystemExit) as exc:
            self.fn(self.flags + ["run", "watch", "15"])
        self.assertEqual(exc.exception.code, 2)
        self.assertEqual(self.events(), ["confirming", "unavailable", "confirming", "unavailable"])
        self.assertEqual(self.call.call_count, 6)

    def test_invalid_snapshot_stops_without_echoing_body(self):
        self.call.return_value = (200, '{"state":"passed","runs":[],"detail":"must never appear"}')
        with self.assertRaises(SystemExit) as exc:
            self.fn(self.flags + ["run", "watch", "15"])
        self.assertEqual(exc.exception.code, 2)
        self.assertNotIn("must never appear", self.err.getvalue())
        self.assertEqual(self.events(), [])

    def test_no_write_fallback(self):
        for args in (["run","rerun","15"], ["run","rerun","15","--failed","--attempt","1"],
                     ["run","watch","15","--failed"], ["pr","watch","4","--interval","0"],
                     ["run","rerun","15","--attempt","2","--sha",SHA]):
            with self.assertRaises(SystemExit):
                self.fn(self.flags + args)
        self.call.assert_not_called()
        self.call.return_value = (202,'{"id":"test"}')
        with self.assertRaisesRegex(SystemExit, "login"):
            self.fn(self.flags + ["run","rerun","15","--failed","--attempt","2","--sha",SHA])
        self.call.assert_called_once()
        self.assertEqual(self.call.call_args.args[2], RERUN)
