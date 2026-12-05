import json
import unittest
import urllib.parse

from broker.brokerlib import oauth
from broker.tests.fake_oauth import FakeOAuth, local_fetch

BACK = "https://broker.test.ts.net/entry/oauth/callback"


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeOAuth()
        self.addCleanup(self.fake.close)
        self.client = oauth.Client(local_fetch, ("http",))
        self.resource = self.fake.base + "/mcp"

    def sign_in(self, now=1000):
        address, ticket, pending = self.client.start(self.resource, BACK)
        back = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.fake.sign_in(address)).query))
        self.assertEqual(back["state"], ticket)
        return self.client.finish(pending, back["code"], now), pending

    def test_sign_in_then_refresh(self):
        (token, state), pending = self.sign_in()
        self.assertIn(token, self.fake.access)
        asked = next(q for m, p, q in self.fake.seen if p == "/authorize")
        self.assertEqual((asked["code_challenge_method"], asked["resource"], asked["scope"], asked["redirect_uri"]),
                         ("S256", self.resource, "read write", BACK))
        self.assertNotIn(pending["verifier"], json.dumps(asked))  # only its hash leaves the broker
        self.assertEqual(next(q for m, p, q in self.fake.seen if p == "/register")["redirect_uris"], [BACK])
        self.assertEqual((state["expires_at"], state["valetkey_oauth"], state["resource"]), (4600, 1, self.resource))
        self.assertEqual(oauth.state_of(json.dumps(state)), state)
        self.assertEqual((oauth.due(state, 4539), oauth.due(state, 4540)), (False, True))
        newer, state2 = self.client.refresh(state, 5000)
        self.assertEqual((newer in self.fake.access, token in self.fake.access, state2["expires_at"]), (True, False, 8600))
        self.assertNotEqual(state2["refresh_token"], state["refresh_token"])
        with self.assertRaises(oauth.Failed) as failed:  # the old refresh token was replaced
            self.client.refresh(state, 5000)
        self.assertNotIn("synthetic", str(failed.exception))

    def test_a_wrong_verifier_or_a_used_code_gets_no_token(self):
        address, _, pending = self.client.start(self.resource, BACK)
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.fake.sign_in(address)).query))["code"]
        with self.assertRaises(oauth.Failed):
            self.client.finish(dict(pending, verifier="other"), code, 1000)
        with self.assertRaises(oauth.Failed):
            self.client.finish(pending, code, 1000)

    def test_a_refused_token_says_what_the_service_said_and_never_more(self):
        said = {"error": "invalid_client", "error_description": "The client does not\nexist <here>.",
                "access_token": ""}
        refusing = lambda url, **kw: (400, said) if url.endswith("/token") else local_fetch(url, **kw)  # noqa: E731
        client = oauth.Client(refusing, ("http",))
        address, _, pending = client.start(self.resource, BACK)
        with self.assertRaisesRegex(oauth.Failed, '^the service did not give a token; it said: '
                                    '"invalid_client The client does not exist here."$'):
            client.finish(pending, "code", 1000)

    def test_a_token_without_an_end_is_never_due_and_one_without_refresh_cannot_renew(self):
        self.fake.lasts = 0
        (_, state), _ = self.sign_in()
        self.assertEqual((state["expires_at"], oauth.due(state, 10 ** 12)), (None, False))
        with self.assertRaises(oauth.Failed):
            self.client.refresh(dict(state, refresh_token=""), 1000)

    def test_a_service_without_registration_or_sign_in_is_refused_in_words(self):
        self.fake.register = False
        with self.assertRaisesRegex(oauth.Failed, "registered by hand"):
            self.client.start(self.resource, BACK)
        with self.assertRaisesRegex(oauth.Failed, "does not offer an OAuth sign-in"):
            oauth.Client(lambda url, **kw: (404, None), ("http",)).start(self.resource, BACK)
        said = {"error": "invalid_redirect_uri", "error_description": "Private redirect URIs\nare <b>not</b> supported"}
        self.fake.register = True  # it offers registration, then refuses ours and says why
        refusing = lambda url, **kw: (400, said) if url.endswith("/register") else local_fetch(url, **kw)  # noqa: E731
        with self.assertRaisesRegex(oauth.Failed, 'did not accept ValetKey as a client; it said: '
                                    '"invalid_redirect_uri Private redirect URIs are bnot/b supported"'):
            oauth.Client(refusing, ("http",)).start(self.resource, BACK)
        with self.assertRaises(oauth.Failed):  # production accepts https addresses only
            oauth.Client(local_fetch).start(self.resource, BACK)

    def test_an_app_registered_by_hand_signs_in_without_registration(self):
        self.fake.register, self.fake.app = False, ("my-app", "s3cr3t/+")
        app = {"client_id": "my-app", "client_secret": "s3cr3t/+", "scope": "read"}

        def sign_in(app, now=1000):
            address, _, pending = self.client.start(self.resource, BACK, app)
            self.assertNotIn("s3cr3t", address)
            asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
            code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.fake.sign_in(address)).query))["code"]
            return asked, self.client.finish(pending, code, now)
        asked, (token, state) = sign_in(app)
        self.assertEqual((asked["client_id"], asked["scope"], asked["resource"]), ("my-app", "read", self.resource))
        self.assertEqual([p for m, p, q in self.fake.seen if p == "/register"], [])
        self.assertIn(token, self.fake.access)
        self.assertEqual((state["own"], state["scope"], state["client_id"], "basic" in state), (True, "read", "my-app", False))
        newer, state2 = self.client.refresh(state, 5000)
        self.assertEqual((newer in self.fake.access, state2["own"], state2["scope"]), (True, True, "read"))
        with self.assertRaises(oauth.Failed) as failed:
            sign_in(dict(app, client_secret="wrong"))
        self.assertNotIn("wrong", str(failed.exception))
        # no scopes of its own: the ones the service lists; a service that takes the secret only in a header
        self.fake.ways = ["client_secret_basic"]
        asked, (token, state) = sign_in(dict(app, scope=""))
        self.assertEqual((asked["scope"], state["basic"], token in self.fake.access), ("read write", True, True))
        self.assertIn(self.client.refresh(state, 5000)[0], self.fake.access)

    def test_what_the_service_says_about_itself_shapes_the_sign_in(self):
        google = {"authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                  "token_endpoint": "https://oauth2.googleapis.com/token"}
        address, _, _ = oauth.Client(lambda url, **kw: (200, google)).start(
            "https://mcp.example.com/mcp", BACK, {"client_id": "my-app"})
        asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
        self.assertEqual((asked["access_type"], asked["prompt"]), ("offline", "consent"))
        takes_doc = dict(google, client_id_metadata_document_supported=True)
        with self.assertRaisesRegex(oauth.Failed, "registered by hand or a client metadata document"):
            oauth.Client(lambda url, **kw: (200, takes_doc)).start("https://mcp.example.com/mcp", BACK)
        ok = {"client_id": "https://client.example.com/valetkey.json", "client_secret": "", "scope": "a b:c"}
        self.assertIsNone(oauth.app_problem(ok))
        for bad in ({"client_id": ""}, {"client_id": "two words"}, {"client_id": "x" * 501}, {"client_id": "caf\u00e9"},
                    {"client_secret": "a b"}, {"client_secret": "line\nbreak"}, {"scope": "a  b"}, {"scope": " a"},
                    {"scope": "a\tb"}, {"scope": "s" * 1001}):
            with self.subTest(bad=bad):
                self.assertIsInstance(oauth.app_problem({**ok, **bad}), str)

    def test_only_public_https_addresses_are_fetched(self):
        for url in ("http://example.com/", "https://example.com:8443/", "https://user@example.com/",
                    "https://127.0.0.1/", "https://[::1]/", "https://10.0.0.5/", "https://192.168.1.1/",
                    "https://100.100.100.100/", "https://169.254.169.254/latest/meta-data"):
            with self.subTest(url=url), self.assertRaises(oauth.Failed):
                oauth.public_fetch(url)

    def test_state_of_reads_only_valetkey_oauth_notes(self):
        for notes in (None, "", "a purpose", "[1]", '{"refresh_token": "x"}', '{"valetkey_oauth": 2}'):
            self.assertIsNone(oauth.state_of(notes), notes)


if __name__ == "__main__":
    unittest.main()
