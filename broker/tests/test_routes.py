import os
import tempfile
import unittest
from pathlib import Path

from broker.brokerlib import routes

CONFIG_DIR = Path(__file__).resolve().parent.parent.parent / "config"


class ValidateItemNameTests(unittest.TestCase):
    def test_validate_project_name_requires_env(self):
        err = routes.validate_item_name("resend-api-key-blog", "blog")
        self.assertIn("dev|qa|prod", err)
        self.assertIsNone(routes.validate_item_name("resend-api-key-blog-qa", "blog"))

    def test_validate_tool_name_without_project(self):
        self.assertIsNone(routes.validate_item_name("notion-api-key", None))
        self.assertIsNotNone(routes.validate_item_name("Notion_Key", None))
        self.assertIn("reserved", routes.validate_item_name("x-backup-20261106", None))
        for name in ("x-backup-2026110\u0666", "x-backup-20261106\n"):
            self.assertNotIn("reserved", routes.validate_item_name(name, None) or "", repr(name))


class MatchItemTests(unittest.TestCase):
    def test_match_item_exact_and_suffix_glob(self):
        pats = ["*-shop-qa"]
        self.assertTrue(routes.match_item("pgpassword-shop-qa", pats))
        self.assertFalse(routes.match_item("pgpassword-shop-prod", pats))
        self.assertTrue(routes.match_item("exact-name", ["exact-name"]))
        self.assertFalse(routes.match_item("axb", ["a*b"]))


class LoadRoutesTests(unittest.TestCase):
    def load_text(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "routes.toml")
            with open(p, "w") as f:
                f.write(text)
            return routes.load_routes(p)

    def test_model_route_rejects_unsupported_provider_and_overrides(self):
        base = ('[model.inference]\nclient="claude"\nprovider="anthropic"\n'
                'org="local"\nitem="model-key"\nnodes=["agent"]\n')
        for invalid in (base.replace('"anthropic"', '"openai"'), base.replace('"anthropic"', '"other"'),
                        base + 'upstream="https://other.example"\n', base + 'paths=["/"]\n',
                        base.replace("model-key", "claude-code-oauth-agent"),
                        base + '[project.inference]\norg="local"\nitems=["a"]\nnodes=["trusted"]\n'):
            with self.subTest(invalid=invalid), self.assertRaises(routes.RoutesError):
                self.load_text(invalid)

    def test_load_routes_example_file(self):
        r = routes.load_routes(CONFIG_DIR / "routes.example.toml")
        self.assertEqual(r.projects["shop"].org, "infra")
        self.assertEqual(r.for_org("local").projects, {})
        self.assertEqual(r.for_org("infra").api, {})
        self.assertIn("stripe-shop", r.for_org("local").api)

    def test_load_routes_rejects_bad_entries(self):
        good_api = ('upstream = "https://x.example"\nauth = "Bearer {}"\n'
                    'methods = ["GET"]\npaths = ["/"]\nnodes = ["a"]\n')
        cases = {
            "bad-org": '[value.bad-org]\norg = "mars"\nitem = "x-key"\nnodes = ["a"]\n',
            "no-nodes": '[value.no-nodes]\norg = "local"\nitem = "x-key"\nnodes = []\n',
            "http-up": '[api.http-up]\norg = "local"\nitem = "x-key"\n'
                       + good_api.replace("https", "http"),
            "value": '[value.value]\norg = "local"\nitem = "x-key"\nnodes = ["a"]\n',
            "bad-item": '[value.bad-item]\norg = "local"\nitem = "Bad_Item"\nnodes = ["a"]\n',
            "empty-proj": '[project.empty-proj]\norg = "infra"\nnodes = ["a"]\nitems = []\n',
        }
        for entry, text in cases.items():
            with self.subTest(entry=entry):
                with self.assertRaises(routes.RoutesError) as cm:
                    self.load_text(text)
                self.assertIn(entry, str(cm.exception))

    def test_tools_limit_is_read_only_or_a_list_of_names(self):
        api = ('[api.notes]\norg = "local"\nitem = "notes-api-key"\nupstream = "https://mcp.x.example"\n'
               'auth = "Bearer {}"\nmethods = ["POST"]\npaths = ["/mcp"]\nnodes = ["devbox"]\n')
        self.assertIsNone(self.load_text(api).api["notes"].tools)
        self.assertEqual(self.load_text(api + 'tools = "read-only"\n').api["notes"].tools, "read-only")
        self.assertEqual(self.load_text(api + 'tools = ["search", "fetch", "search"]\n').api["notes"].tools,
                         ["fetch", "search"])
        for bad in ('"all"', "[]", '["a b"]', "[1]", "true", '["ok", "new\\nline"]'):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                self.load_text(api + f"tools = {bad}\n")
        spec = dict(name="notes", org="local", item="notes-api-key", upstream="https://mcp.x.example",
                    methods=["POST"], paths=["/mcp"])
        self.assertEqual(routes.proposed_api(dict(spec, tools=["search"]), "devbox").tools, ["search"])
        with self.assertRaises(routes.RoutesError):
            routes.proposed_api(dict(spec, tools="everything"), "devbox")

    def test_a_route_can_use_the_owners_sign_in(self):
        api = ('[api.notes]\norg = "local"\nitem = "notes-oauth"\nupstream = "https://mcp.x.example"\n'
               'auth = "Bearer {}"\nmethods = ["POST"]\npaths = ["/mcp"]\nnodes = ["devbox"]\n')
        self.assertEqual((self.load_text(api).api["notes"].oauth, self.load_text(api + "oauth = true\n").api["notes"].oauth),
                         (False, True))
        with self.assertRaises(routes.RoutesError):
            self.load_text(api + 'oauth = "yes"\n')
        spec = dict(name="notes", org="local", item="notes-oauth", upstream="https://mcp.x.example",
                    methods=["POST"], paths=["/mcp"], auth="oauth")
        route = routes.proposed_api(spec, "devbox")
        self.assertEqual((route.oauth, route.auth), (True, "Bearer {}"))

    def test_a_key_can_go_in_another_header_a_query_parameter_or_the_path(self):
        api = ('[api.x]\norg = "local"\nitem = "x-api-key"\nupstream = "https://api.x.example"\n'
               'methods = ["GET"]\npaths = ["/v1"]\nnodes = ["devbox"]\n')
        plain = self.load_text(api + 'auth = "Bearer {}"\n').api["x"]
        self.assertEqual((plain.auth_header, plain.direct, routes.join_binding(plain)),
                         ("Authorization", False, dict(org="local", item="x-api-key", upstream="https://api.x.example",
                                                       auth="Bearer {}", auth_header="Authorization")))
        own = self.load_text(api + 'auth = "{}"\nheader = "xi-api-key"\n').api["x"]
        self.assertEqual((own.auth_header, own.direct, own.own), ("xi-api-key", False, {"xi-api-key"}))  # fnox still swaps it
        self.assertEqual(own.place("V", "/v1/a", "b=1", {"Accept": "*/*"}),
                         ("/v1/a?b=1", {"Accept": "*/*", "xi-api-key": "V"}))
        two = self.load_text(api + 'auth = "{}"\nheader = "DD-API-KEY"\nalso = { DD-APPLICATION-KEY = "dd-app-key" }\n').api["x"]
        self.assertEqual((two.direct, two.own, routes.join_binding(two)["also"]),
                         (True, {"dd-api-key", "dd-application-key"}, {"DD-APPLICATION-KEY": "dd-app-key"}))
        asked = self.load_text(api + 'query = "key"\n').api["x"]
        self.assertEqual((asked.auth, asked.direct), ("{}", True))
        self.assertEqual(asked.place("a+b/c", "/v1/geo", "q=x&key=mine&k%65y=mine", {})[0], "/v1/geo?q=x&key=a%2Bb%2Fc")
        self.assertEqual(asked.place("V", "/v1/geo", "", {}), ("/v1/geo?key=V", {}))
        pathed = self.load_text(api + 'prefix = "/bot{}"\n').api["x"]
        self.assertEqual(pathed.place("12:ab-c", "/v1/send", "", {})[0], "/bot12:ab-c/v1/send")
        self.assertEqual(self.load_text(api + 'prefix = "/services/{}"\n').api["x"].place("T0/B0/xyz", "/", "", {})[0],
                         "/services/T0/B0/xyz")  # a webhook address: the whole path is the secret
        for value in ("a b", "a?b", "a/../b", "a//b", "a#b", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pathed.place(value, "/v1/send", "", {})
        for bad in ('auth = "{}"\nheader = "Host"\n', 'auth = "{}"\nheader = "a b"\n', 'query = "a&b"\n',
                    'prefix = "/bot"\n', 'prefix = "bot{}"\n', 'prefix = "/a/../{}"\n', 'query = "key"\nprefix = "/b{}"\n',
                    'auth = "{}"\nheader = "X-Key"\nquery = "key"\n', 'query = "key"\nauth = "Bearer {}"\n',
                    'auth = "{}"\nheader = "X-Key"\nalso = { x-key = "other-key" }\n',
                    'auth = "Bearer {}"\nalso = { X-Two = "Bad_Item" }\n', 'auth = "Bearer {}"\nalso = ["X-Two"]\n',
                    'auth = "Bearer {}"\noauth = true\nalso = { X-Two = "other-key" }\n',
                    'auth = "sigv4:us-east-1/s3@arn:aws:iam::123456789012:role/r"\nquery = "key"\n',
                    'auth = "Bearer {}"\nca = "relative.pem"\n', 'auth = "Bearer {}"\nca = "/nonexistent/ca.pem"\n'):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                self.load_text(api + bad)

    def test_a_service_on_your_own_network_takes_a_port_and_its_own_ca(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pem") as ca:
            lab = self.load_text('[api.pve]\norg = "local"\nitem = "pve-token"\nupstream = "https://pve.lan:8006"\n'
                                 'auth = "PVEAPIToken=agent@pve!ro={}"\nmethods = ["GET"]\npaths = ["/api2/json"]\n'
                                 f'nodes = ["devbox"]\nca = "{ca.name}"\n').api["pve"]
            self.assertEqual((lab.ca, lab.own_port, lab.direct, routes.join_binding(lab)["ca"]),
                             (ca.name, True, True, ca.name))

    def test_an_agent_can_propose_a_header_of_its_own_a_query_parameter_and_more_keys(self):
        spec = dict(name="voice", org="local", item="voice-api-key", upstream="https://api.voice.example",
                    methods=["POST"], paths=["/v1"])
        r = routes.proposed_api(dict(spec, auth_header="xi-api-key"), "devbox")
        self.assertEqual((r.auth_header, r.auth, r.direct), ("xi-api-key", "{}", False))
        self.assertEqual(routes.proposed_api(dict(spec, auth_header="Authorization"), "devbox").auth, "{}")  # no Bearer
        r = routes.proposed_api(dict(spec, query="key"), "devbox")
        self.assertEqual((r.query, r.auth, r.direct), ("key", "{}", True))
        r = routes.proposed_api(dict(spec, auth_header="DD-API-KEY", also={"DD-APPLICATION-KEY": "dd-app-key"}), "devbox")
        self.assertEqual((r.also, r.direct), ({"DD-APPLICATION-KEY": "dd-app-key"}, True))
        self.assertEqual(routes.proposed_api(dict(spec, also={"X-Two": "other-key"}), "devbox").auth, "Bearer {}")
        self.assertTrue(routes.new_kind(dict(spec, query="key")))
        self.assertFalse(routes.new_kind(spec))
        # A path may name one model and one action, the way Google's and Amazon's model APIs write them.
        one = ["/v1beta/models/gemini-4-argon:generateContent", "/model/us.amazon.nova-pro-v1:0/converse"]
        self.assertEqual(routes.proposed_api(dict(spec, paths=one), "devbox").paths, sorted(one))
        for path, ok in (("/v1beta/models/gemini-4-argon:generateContent", True),
                         ("/v1beta/models/gemini-4-argon%3AgenerateContent", True),
                         ("/model/us.amazon.nova-pro-v1%3A0/converse", True),
                         ("/v1beta/models/gemini-4-argon:streamGenerateContent", False),
                         ("/v1beta/models/gemini-4-argon", False), ("/v1beta/models/other:generateContent", False),
                         ("/model/us.amazon.nova-pro-v1:0/invoke", False)):
            self.assertEqual(routes.api_path_allowed(path, one), ok, path)
        aws = "sigv4:us-east-1/s3@arn:aws:iam::123456789012:role/r"
        for bad in (dict(auth_header="xi-api-key", auth="basic"), dict(query="key", auth="bearer"),
                    dict(auth_header="X-Key", query="key"), dict(auth_header="Content-Length"), dict(query="a=b"),
                    dict(also={"X-Two": "Bad Item"}), dict(also={"Host": "other-key"}), dict(also="X-Two"),
                    dict(also={"X-Two": "other-key"}, auth="oauth"), dict(also={"X-Two": "other-key"}, auth=aws),
                    dict(prefix="/bot{}"), dict(ca="/etc/ssl/cert.pem")):  # the path and a CA: the owner's to write
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                routes.proposed_api(dict(spec, **bad), "devbox")

    def test_a_route_can_use_a_token_the_broker_fetches(self):
        api = ('[api.x]\norg = "local"\nupstream = "https://graph.example.com"\nmethods = ["GET"]\npaths = ["/v1"]\n'
               'nodes = ["devbox"]\n')
        client = "client-credentials:https://login.example.com/t/oauth2/token?scope=api%3A%2F%2Fx%2F.default"
        r = self.load_text(api + f'item = "graph-client"\nauth = "{client}"\n').api["x"]
        self.assertEqual((r.item, r.direct, r.place("TOK", "/v1/me", "", {})),
                         ("graph-client", True, ("/v1/me", {"Authorization": "Bearer TOK"})))
        self.assertEqual(routes.join_binding(r)["auth"], client)  # a join is tied to the token address and scope
        google = "google:https://www.googleapis.com/auth/devstorage.read_only"
        self.assertEqual(self.load_text(api + f'item = "gcp-key"\nauth = "{google}"\n').api["x"].item, "gcp-key/notes")
        self.assertEqual(self.load_text(api + f'item = "gcp-key/notes"\nauth = "{google}"\n').api["x"].item, "gcp-key/notes")
        for bad in (f'item = "k"\nauth = "{client}"\noauth = true\n', f'item = "k"\nauth = "{client}"\nquery = "t"\n',
                    f'item = "k"\nauth = "{google}"\nheader = "X-Key"\n', 'item = "k"\nauth = "google:"\n',
                    'item = "k"\nauth = "client-credentials:http://login.example.com/t"\n'):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                self.load_text(api + bad)
        spec = dict(name="x", org="local", item="gcp-key", upstream="https://storage.googleapis.com",
                    methods=["GET"], paths=["/storage/v1"], auth=google)
        proposed = routes.proposed_api(spec, "devbox")
        self.assertEqual((proposed.item, proposed.auth, routes.new_kind(spec)), ("gcp-key/notes", google, True))
        app = dict(spec, upstream="https://api.github.com", paths=["/repos/acme"], auth="github-app:12345/678")
        self.assertEqual(routes.proposed_api(app, "devbox").item, "gcp-key/notes")
        self.assertEqual(routes.proposed_api(dict(spec, upstream="https://graph.example.com", auth=client), "devbox").item, "gcp-key")
        # An agent cannot send a kind's tokens to another service, or to one that hands out credentials.
        for bad in (dict(upstream="https://evil.example.com"), dict(upstream="https://iamcredentials.googleapis.com"),
                    dict(app, upstream="https://uploads.example.com"), dict(auth=google, also={"X-Two": "other-key"}),
                    dict(auth=google, query="key"), dict(auth="google:")):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                routes.proposed_api(dict(spec, **bad), "devbox")

    def test_bellhop_machines_are_named_apart_from_agents_and_owners(self):
        loaded = self.load_text('[security]\nagent_nodes = ["devbox"]\nbellhop_nodes = ["bellhop"]\n')
        self.assertEqual((loaded.bellhop_nodes, loaded.for_org("local").bellhop_nodes), (["bellhop"], ["bellhop"]))
        self.assertEqual(self.load_text('[security]\nagent_nodes = ["devbox"]\n').bellhop_nodes, [])
        for bad in ('agent_nodes = ["devbox"]\nbellhop_nodes = ["devbox"]', 'bellhop_nodes = "bellhop"',
                    'trusted_value_nodes = ["srv"]\nbellhop_nodes = ["srv"]', 'bellhop_nodes = ["Bell Hop"]'):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                self.load_text("[security]\n" + bad + "\n")
        with self.assertRaises(routes.RoutesError):
            loaded.validate_owners(["laptop", "bellhop"])

    def test_the_vault_machine_is_named_apart_from_every_other_kind(self):
        loaded = self.load_text('[security]\nagent_nodes = ["devbox"]\nvault_nodes = ["vault"]\n')
        self.assertEqual((loaded.vault_nodes, loaded.for_org("infra").vault_nodes), (["vault"], ["vault"]))
        self.assertEqual(self.load_text('[security]\nagent_nodes = ["devbox"]\n').vault_nodes, [])
        for bad in ('agent_nodes = ["devbox"]\nvault_nodes = ["devbox"]', 'vault_nodes = "vault"',
                    'trusted_value_nodes = ["srv"]\nvault_nodes = ["srv"]',
                    'bellhop_nodes = ["bellhop"]\nvault_nodes = ["bellhop"]'):
            with self.subTest(bad=bad), self.assertRaises(routes.RoutesError):
                self.load_text("[security]\n" + bad + "\n")
        with self.assertRaises(routes.RoutesError):
            loaded.validate_owners(["laptop", "vault"])

    def test_an_aws_route_names_its_region_service_and_role(self):
        role = "@arn:aws:iam::123456789012:role/agent-mcp"
        aws = "sigv4:us-east-1/aws-mcp" + role
        api = ('[api.aws]\norg = "local"\nitem = "aws-mcp-key"\nupstream = "https://aws-mcp.us-east-1.api.aws"\n'
               'methods = ["POST"]\npaths = ["/mcp"]\nnodes = ["devbox"]\n')
        self.assertEqual(self.load_text(api + f'auth = "{aws}"\n').api["aws"].auth, aws)
        self.load_text(api + f'auth = "sigv4:us-east-1/sts{role}"\n')  # the owner may write any service
        # No role, no route: nothing is ever signed with the stored user key itself.
        for bad in ("sigv4:us-east-1/aws-mcp", "sigv4:us-east-1", "sigv4:us-east-1/", "sigv4:US-EAST-1/s3" + role,
                    "sigv4"):
            with self.assertRaises(routes.RoutesError):
                self.load_text(api + f'auth = "{bad}"\n')
        # Storage outside AWS has no roles and signs with its own key; that form never signs for AWS.
        own = 'auth = "sigv4-key:auto/s3"\n'
        with self.assertRaisesRegex(routes.RoutesError, "takes a role"):
            self.load_text(api + own)
        files = api.replace("https://aws-mcp.us-east-1.api.aws", "https://account.r2.example.com")
        loaded = self.load_text(files + own).api["aws"]
        self.assertEqual((loaded.auth, loaded.direct), ("sigv4-key:auto/s3", True))
        with self.assertRaises(routes.RoutesError):
            self.load_text(files + own + 'header = "X-Key"\n')
        spec = dict(name="aws", org="local", item="aws-mcp-key", upstream="https://aws-mcp.us-east-1.api.aws",
                    methods=["POST"], paths=["/mcp"], auth=aws)
        outside = dict(spec, upstream="https://account.r2.example.com", auth="sigv4-key:auto/s3")
        self.assertEqual(routes.proposed_api(outside, "devbox").auth, "sigv4-key:auto/s3")
        self.assertEqual((routes.new_kind(outside), routes.new_kind(spec)), (True, False))
        with self.assertRaisesRegex(routes.RoutesError, "takes a role"):
            routes.proposed_api(dict(spec, auth="sigv4-key:us-east-1/s3"), "devbox")
        route = routes.proposed_api(spec, "devbox")
        self.assertEqual((route.auth, route.oauth), (aws, False))
        self.assertEqual(routes.join_binding(route)["auth"], aws)  # a join is tied to the service and the role
        # An agent cannot propose a service that hands out credentials or stored secrets.
        for bad in ("sigv4:us-east-1/sts" + role, "sigv4:us-east-1/iam" + role, "sigv4:us-east-1/secretsmanager" + role,
                    "sigv4:us-east-1/aws-mcp", "sigv4", "Bearer {}"):
            with self.assertRaises(routes.RoutesError):
                routes.proposed_api(dict(spec, auth=bad), "devbox")

    def test_reserved_route_names(self):
        self.assertIn("backups", routes.RESERVED_ROUTES)
        api = ('upstream = "https://x.example"\nauth = "Bearer {}"\n'
               'methods = ["GET"]\npaths = ["/"]\nnodes = ["a"]\nitem = "x-key"\norg = "local"\n')
        for name in ("value", "check", "refresh", "names", "v1", "backups"):
            for text in (f"[api.{name}]\n" + api,
                         f'[value.{name}]\norg = "local"\nitem = "x-key"\nnodes = ["a"]\n',
                         f'[project.{name}]\norg = "infra"\nnodes = ["a"]\nitems = ["*-x-qa"]\n'):
                with self.subTest(text=text):
                    with self.assertRaises(routes.RoutesError) as cm:
                        self.load_text(text)
                    self.assertIn("reserved", str(cm.exception))

    def test_notes_suffix_allowed(self):
        r = self.load_text('[value.n]\norg = "local"\nitem = "tok-key/notes"\nnodes = ["a"]\n')
        self.assertEqual(r.values["n"].item, "tok-key/notes")

    def test_raw_reads_default_to_denied_and_policy_survives_org_filter(self):
        self.assertFalse(self.load_text("").may_read_values("devbox"))
        r = self.load_text('[security]\nagent_nodes = ["devbox"]\ntrusted_value_nodes = ["app"]')
        for org in ("local", "infra"):
            self.assertFalse(r.for_org(org).may_read_values("devbox"))
            self.assertTrue(r.for_org(org).may_read_values("app"))
        with self.assertRaises(routes.RoutesError):
            r.validate_owners(["devbox"])

    def test_claude_opt_in_bound_to_one_exact_local_agent_and_item(self):
        config = ('[security]\nagent_nodes=["worker", "other"]\n'
                  '[value.claude-code-oauth-worker]\norg="local"\n'
                  'item="claude-code-oauth-worker"\nnodes=["worker"]\nclaude_setup_token=true')
        policy = self.load_text(config)
        ref = "claude-code-oauth-worker"
        self.assertTrue(policy.for_org("local").allows_claude_setup_token("worker", ref))
        self.assertFalse(policy.for_org("infra").allows_claude_setup_token("worker", ref))
        self.assertFalse(policy.allows_claude_setup_token("other", ref))
        self.assertFalse(policy.may_read_values("worker"))
        for old, new in (("true", "false"), ("true", '"true"'), ('org="local"', 'org="infra"'),
                         ('item="' + ref, 'item="other'),
                         ('item="' + ref + '"', 'item="' + ref + '/notes"'),
                         ("value." + ref, "value.alias"), ('nodes=["worker"]', 'nodes=["other"]'),
                         ('nodes=["worker"]', 'nodes=["worker","other"]'),
                         ('agent_nodes=["worker", "other"]', 'agent_nodes=[]')):
            with self.subTest(new=new), self.assertRaises(routes.RoutesError):
                self.load_text(config.replace(old, new))

    def test_policy_rejects_role_conflicts_and_typos(self):
        for text in ('[security]\nagent_nodes=["a"]\ntrusted_value_nodes=["a"]',
                     '[security]\ntrusted_values_nodes=["a"]',
                     '[security]\nagent_nodes="a"',
                     '[security]\nagent_nodes=["A"]',
                     '[security]\nagent_nodes=["a"]\n[value.key]\norg="local"\nitem="key"\nnodes=["a"]',
                     '[security]\nagent_nodes=["a"]\n[project.app]\norg="infra"\nitems=["*-qa"]\nnodes=["a"]'):
            with self.subTest(text=text), self.assertRaises(routes.RoutesError):
                self.load_text(text)

    def test_api_prefix_matches_path_segments(self):
        for path in ("/emails", "/emails/one", "/emails/a%20b", "/emails/caf%C3%A9"):
            self.assertTrue(routes.api_path_allowed(path, ["/emails"]), path)
        for path in ("/emails-admin", "/emails/%2e%2e/admin", "/emails/%252fadmin",
                     "/emails\\admin", "/emails/%5cadmin", "/emails/./x", "/emails//x"):
            self.assertFalse(routes.api_path_allowed(path, ["/emails"]), path)

    def test_names_reject_newlines(self):
        self.assertIsNotNone(routes.validate_item_name("key\n", None))

    def test_upstream_rejects_ambiguous_origins(self):
        import json
        for up in ("https://user@api.example", "https://api.example/path", "https://api.example?x=1",
                   "https://api.example:0", "https://", "https://api.example\n"):
            text = ('[api.test]\norg="local"\nitem="key"\nnodes=["a"]\nauth="Bearer {}"\n'
                    'methods=["GET"]\npaths=["/"]\nupstream=' + json.dumps(up))
            with self.subTest(up=up), self.assertRaises(routes.RoutesError):
                self.load_text(text)


class EntryConfigTests(unittest.TestCase):
    def test_load_entry_config(self):
        c = routes.load_entry_config(CONFIG_DIR / "entry.example.toml")
        self.assertEqual(c.owner_nodes, ["laptop", "tablet", "phone"])
        self.assertEqual(c.tailnet_name, "valetkey-broker.example.ts.net")


if __name__ == "__main__":
    unittest.main()
