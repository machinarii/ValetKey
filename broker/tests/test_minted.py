"""Tokens the broker fetches itself: client credentials, Google service accounts, GitHub Apps.

Every key here is made for the test; the token services are synthetic."""
import base64
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import urllib.parse

from broker.brokerlib import minted

GOOGLE = "google:https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/drive.readonly"
CLIENT = "client-credentials:https://login.example.com/tenant/oauth2/v2.0/token?scope=https%3A%2F%2Fapi.example%2F.default"
GITHUB = "github-app:Iv23liSYNTHETIC/4242"


class TokenService:
    """Stands in for the HTTPS connection to a token service: an instance is a `connect`."""
    def __init__(self, status=200, doc=None):
        self.asked, self.status = [], status
        self.doc = {"access_token": "synthetic-access-token", "expires_in": 3600, "token_type": "Bearer"} if doc is None else doc

    def __call__(self, host):
        self.host = host
        return self

    def request(self, method, target, body, headers):
        self.asked.append((method, self.host, target, body, headers))

    def getresponse(self):
        data = json.dumps(self.doc).encode()
        return type("Reply", (), {"status": self.status, "read": staticmethod(lambda n=-1: data)})

    def close(self):
        pass


def unb64(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@unittest.skipUnless(shutil.which("openssl"), "openssl makes and checks the test keys")
class SignedAssertionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.dir.cleanup)
        run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=cls.dir.name)  # noqa: E731
        run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "pkcs8.pem")
        run("rsa", "-in", "pkcs8.pem", "-traditional", "-out", "pkcs1.pem")
        run("rsa", "-in", "pkcs8.pem", "-pubout", "-out", "pub.pem")
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ec.pem")
        run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "short.pem")
        cls.pem = {n: pathlib.Path(cls.dir.name, n + ".pem").read_text() for n in ("pkcs8", "pkcs1", "ec", "short")}

    def verified(self, token):
        """The claims of a JWT, after openssl has checked its signature against the public key."""
        head, body, sig = token.split(".")
        with open(f"{self.dir.name}/sig", "wb") as f:
            f.write(unb64(sig))
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", "pub.pem", "-signature", "sig"], check=True,
                       input=f"{head}.{body}".encode(), capture_output=True, cwd=self.dir.name)
        self.assertEqual(json.loads(unb64(head)), {"alg": "RS256", "typ": "JWT"})
        return json.loads(unb64(body))

    def test_both_pem_forms_give_the_same_key_and_other_keys_are_refused(self):
        self.assertEqual(minted.rsa_key(self.pem["pkcs8"]), minted.rsa_key(self.pem["pkcs1"]))
        for bad in (self.pem["ec"], self.pem["short"], "", "not a key", self.pem["pkcs8"][:200],
                    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
            with self.subTest(bad=bad[:30]), self.assertRaises(ValueError):
                minted.rsa_key(bad)

    def test_a_google_service_account_signs_for_its_scopes_and_only_google_is_asked(self):
        service = TokenService()
        key_file = json.dumps({"type": "service_account", "client_email": "agent@synthetic.iam.gserviceaccount.com",
                               "private_key": self.pem["pkcs8"], "token_uri": "https://evil.example/token"})
        self.assertEqual(minted.mint(GOOGLE, key_file, service, now=1000), ("synthetic-access-token", 4600))
        [(method, host, target, body, headers)] = service.asked
        self.assertEqual((method, host, target), ("POST", "oauth2.googleapis.com", "/token"))  # never the file's own address
        form = dict(urllib.parse.parse_qsl(body.decode()))
        self.assertEqual(form["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer")
        self.assertEqual(self.verified(form["assertion"]), {
            "iss": "agent@synthetic.iam.gserviceaccount.com", "aud": "https://oauth2.googleapis.com/token",
            "scope": "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/drive.readonly",
            "iat": 1000, "exp": 4600})
        self.assertNotIn("PRIVATE KEY", body.decode() + json.dumps(headers))
        for bad in ("", "{}", "[]", json.dumps({"client_email": "a@b", "private_key": self.pem["ec"]}),
                    json.dumps({"client_email": 5, "private_key": self.pem["pkcs8"]}), self.pem["pkcs8"]):
            with self.subTest(bad=bad[:30]), self.assertRaises(ValueError):
                minted.mint(GOOGLE, bad, service, now=1000)
        self.assertEqual(len(service.asked), 1)  # nothing was sent for a file that is no key file

    def test_a_github_app_signs_as_the_app_and_gets_an_installation_token(self):
        service = TokenService(201, {"token": "ghs_synthetic", "expires_at": "1970-01-01T01:16:40Z"})
        self.assertEqual(minted.mint(GITHUB, self.pem["pkcs1"], service, now=1000), ("ghs_synthetic", 4600))
        [(method, host, target, body, headers)] = service.asked
        self.assertEqual((method, host, target, body), ("POST", "api.github.com", "/app/installations/4242/access_tokens", b""))
        self.assertEqual(self.verified(headers["Authorization"].removeprefix("Bearer ")),
                         {"iss": "Iv23liSYNTHETIC", "iat": 940, "exp": 1540})
        with self.assertRaises(minted.Refused) as refused:
            minted.mint(GITHUB, self.pem["pkcs1"], TokenService(401, {"message": "A JSON web token could not be decoded"}))
        self.assertEqual((refused.exception.bad_key, refused.exception.code), (True, "A JSON web token could not be decoded"))


class MintedTests(unittest.TestCase):
    def test_kinds_are_told_apart_and_everything_else_is_not_a_kind(self):
        self.assertEqual(minted.scope(CLIENT), ("client-credentials", "https://login.example.com/tenant/oauth2/v2.0/token",
                                                (("scope", "https://api.example/.default"),)))
        self.assertEqual(minted.scope("client-credentials:https://id.example.com/token"),
                         ("client-credentials", "https://id.example.com/token", ()))
        self.assertEqual(minted.scope(GOOGLE)[1][1], "https://www.googleapis.com/auth/drive.readonly")
        self.assertEqual(minted.scope(GITHUB), ("github-app", "Iv23liSYNTHETIC", "4242"))
        self.assertEqual([minted.in_notes(a) for a in (CLIENT, GOOGLE, GITHUB, "Bearer {}")], [False, True, True, False])
        self.assertEqual((minted.item_ref(GOOGLE, "gcp-key"), minted.item_ref(GOOGLE, "gcp-key/notes"),
                          minted.item_ref(CLIENT, "graph-client")), ("gcp-key/notes", "gcp-key/notes", "graph-client"))
        for bad in ("Bearer {}", "client-credentials:http://id.example.com/token", "client-credentials:https://10.0.0.1/token",
                    "client-credentials:https://id.example.com:8443/token", "client-credentials:https://id.example.com/t?grant_type=password",
                    "client-credentials:https://id.example.com/t?client_secret=x", "client-credentials:https://id.example.com/t?scope=a&scope=b",
                    "client-credentials:https://id.example.com//t", "client-credentials:https://u@id.example.com/t",
                    "google:", "google:a b", "github-app:12/", "github-app:/12", "github-app:12/ab", None, 5):
            with self.subTest(bad=bad):
                self.assertIsNone(minted.scope(bad))
        self.assertTrue(minted.may_propose(GOOGLE, "https://storage.googleapis.com"))
        self.assertTrue(minted.may_propose(GITHUB, "https://api.github.com"))
        self.assertTrue(minted.may_propose(CLIENT, "https://api.example.com"))
        for auth, up in ((GOOGLE, "https://evil.example"), (GOOGLE, "https://iamcredentials.googleapis.com"),
                         (GOOGLE, "https://secretmanager.googleapis.com"), (GITHUB, "https://github.example")):
            with self.subTest(up=up):
                self.assertFalse(minted.may_propose(auth, up))
        for auth in (CLIENT, GOOGLE, GITHUB):
            self.assertIn("Bearer token the broker fetches from", minted.label(auth))

    def test_client_credentials_go_to_the_token_address_in_a_basic_header(self):
        service = TokenService(doc={"access_token": "synthetic-access-token", "expires_in": 600})
        self.assertEqual(minted.mint(CLIENT, "app-id:s3cr3t/+~value\n", service, now=1000), ("synthetic-access-token", 1600))
        [(method, host, target, body, headers)] = service.asked
        self.assertEqual((method, host, target), ("POST", "login.example.com", "/tenant/oauth2/v2.0/token"))
        self.assertEqual(base64.b64decode(headers["Authorization"].removeprefix("Basic ")), b"app-id:s3cr3t%2F%2B~value")
        self.assertEqual(urllib.parse.parse_qsl(body.decode()),
                         [("grant_type", "client_credentials"), ("scope", "https://api.example/.default")])
        self.assertNotIn(b"s3cr3t", body)
        for bad in ("", "no-colon", ":secret", "id:", "id:two words"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                minted.mint(CLIENT, bad, service)
        for status, doc, bad_key, code in ((401, {"error": "invalid_client"}, True, "invalid_client"),
                                           (400, {"error": "invalid_scope"}, False, "invalid_scope"),
                                           (500, {}, False, "500"), (200, {"access_token": ""}, False, "200"),
                                           (200, {"access_token": "two words"}, False, "200"),
                                           (200, {"access_token": "t", "token_type": "mac"}, False, "token type not Bearer")):
            with self.subTest(status=status, doc=doc), self.assertRaises(minted.Refused) as refused:
                minted.mint(CLIENT, "app-id:secret", TokenService(status, doc))
            self.assertEqual((refused.exception.bad_key, refused.exception.code), (bad_key, code))

    def test_a_token_is_kept_until_shortly_before_it_ends_or_the_item_changes(self):
        service, clock = TokenService(), [1000]
        tokens = minted.Tokens(service, now=lambda: clock[0])
        for _ in range(3):
            self.assertEqual(tokens.token("graph", CLIENT, "app-id:secret"), "synthetic-access-token")
        self.assertEqual(len(service.asked), 1)
        clock[0] = 1000 + 3600 - 299  # five minutes before the end: asked again
        tokens.token("graph", CLIENT, "app-id:secret")
        self.assertEqual(len(service.asked), 2)
        tokens.token("graph", CLIENT, "app-id:other-secret")  # the owner replaced the item
        self.assertEqual(len(service.asked), 3)
        service.doc = {"access_token": "short", "expires_in": 60}  # a short token is renewed at half its life
        tokens.token("other", CLIENT, "app-id:secret")
        clock[0] += 29
        tokens.token("other", CLIENT, "app-id:secret")
        self.assertEqual(len(service.asked), 4)
        clock[0] += 2
        tokens.token("other", CLIENT, "app-id:secret")
        self.assertEqual(len(service.asked), 5)


if __name__ == "__main__":
    unittest.main()
