import json
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

from broker.brokerlib import provider
from broker.brokerlib.routes import ApiRoute, load_routes


def connection(data, status=200):
    conn = Mock()
    resp = conn.getresponse.return_value
    resp.status = status
    resp.getheader.return_value = "application/json"
    resp.read.return_value = json.dumps(data).encode()
    return conn


class Reports(unittest.TestCase):
    def setUp(self):
        self.route = ApiRoute("tasks", "infra", "tasks-reader", "https://views.example.com",
                              "Bearer {}", ["GET"], ["/daily"], ["builder"], infisical_report=True)
        self.cfg = dict(projectId="test", environment="qa", secretPath="/views",
                        bindings={"tasks":dict(upstream=self.route.upstream, item=self.route.item,
                                               path="/daily", secret="READ", auth=self.route.auth)})
        self.login = connection({"accessToken":"synthetic-access"})
        self.secret = connection({"secret":{"secretValue":"synthetic-report"}})
        self.source = Mock(side_effect=[self.login, self.secret])
        self.provider = self.configured()
        self.handler = Mock(command="GET")
        self.handler.server.ctx = {"provider": self.provider, "limiter": Mock(), "minted": Mock()}
        self.upstream = connection([{"count":5}])

    def configured(self):
        return provider.Provider(self.cfg, SimpleNamespace(api={"tasks":self.route}), lambda: {}, self.source)

    def report(self, path="/daily", query="", body=b""):
        provider.report(self.handler, "builder", self.route, path, query, body, lambda *_: self.upstream)

    def test_documented_configuration_and_bootstrap_isolation(self):
        _, example, config = re.findall(r"```toml\n(.*?)```", Path("docs/workload-access.md").read_text(), re.S)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "routes.toml"
            path.write_text('[security]\nagent_nodes=["review-vm"]\n' + example)
            routes = load_routes(path).for_org("infra")
        cache = Mock()
        cache.get.return_value = "synthetic-client"
        with patch("builtins.open", mock_open(read_data=config.encode())):
            binding = provider.configured("infra", routes, "fixture", cache)
            self.assertEqual(binding.source()["clientId"], "example-client-id")
            cache.get.assert_called_once_with("infisical-identity-infra")
            routes.values["leak"] = SimpleNamespace(item="infisical-identity-infra")
            with self.assertRaises(ValueError):
                provider.configured("infra", routes, "fixture", cache)

    def test_exact_report(self):
        self.report()
        self.assertEqual(self.secret.request.call_args.args[1],
                         "/api/v4/secrets/READ?projectId=test&environment=qa&secretPath=%2Fviews")
        self.assertEqual(self.upstream.request.call_args.args[3]["Authorization"], "Bearer synthetic-report")
        self.handler.send_bytes.assert_called_with(200, b'[{"count": 5}]', "application/json")

    def test_dynamic(self):
        self.cfg["bindings"]["tasks"]["auth"] = self.route.auth = "client-credentials:https://auth.example.org/token"
        self.handler.server.ctx["provider"] = self.configured()
        self.handler.server.ctx["minted"].token.return_value = "synthetic-ephemeral"
        self.report()
        self.assertEqual(self.upstream.request.call_args.args[3]["Authorization"], "Bearer synthetic-ephemeral")

    def test_client_cannot_change_view(self):
        self.report("/daily/more")
        self.report(query="select=id")
        self.report(body=b"extra")
        self.assertEqual(self.handler.deny.call_count, 3)
        self.source.assert_not_called()
        self.route.upstream = "https://changed.example.org"
        with self.assertRaises(ValueError):
            self.configured()

    def test_redirect_denied(self):
        self.login.getresponse.return_value.status = 302
        self.report()
        self.upstream.request.assert_not_called()
        self.handler.send_bytes.assert_not_called()
        self.handler.deny.assert_called_once()

    def test_secret_echo_denied(self):
        self.upstream = connection({"debug":"synthetic-report"})
        self.report()
        self.handler.send_bytes.assert_not_called()
        self.handler.deny.assert_called_once()
