"""The SigV4 signer against signatures AWS publishes, with AWS's own example key (not a real one)."""
import calendar
import unittest
import urllib.parse

from broker.brokerlib import sigv4
from broker.tests import fake_sts

NOW = calendar.timegm((2015, 8, 30, 12, 36, 0))
KEY = ("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")


def sign(method, host, path, query="", headers=None, body=b"", service="service"):
    return sigv4.sign(method, host, path, query, headers or {}, body, *KEY, "us-east-1", service, NOW)


def signature(headers):
    return headers["Authorization"].rsplit("Signature=", 1)[1]


class SigV4Tests(unittest.TestCase):
    def test_published_signatures(self):
        # AWS's test suite: get-vanilla, get-vanilla-query-order-key-case, post-x-www-form-urlencoded
        self.assertEqual(signature(sign("GET", "example.amazonaws.com", "/")[1]),
                         "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")
        target, headers = sign("GET", "example.amazonaws.com", "/", "Param2=value2&Param1=value1")
        self.assertEqual((target, signature(headers)), (
            "/?Param1=value1&Param2=value2", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"))
        self.assertEqual(signature(sign("POST", "example.amazonaws.com", "/", "", {
            "Content-Type": "application/x-www-form-urlencoded"}, b"Param1=value1")[1]),
            "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a")
        # The IAM ListUsers example from the SigV4 documentation
        _, headers = sign("GET", "iam.amazonaws.com", "/", "Action=ListUsers&Version=2010-05-08", {
            "content-type": "application/x-www-form-urlencoded; charset=utf-8"}, service="iam")
        self.assertEqual(headers["Authorization"], (
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
            "SignedHeaders=content-type;host;x-amz-date, "
            "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"))
        self.assertEqual(headers["X-Amz-Date"], "20150830T123600Z")

    def test_the_callers_own_signing_headers_never_go_out(self):
        mine = {"Authorization": "Bearer from-the-agent", "X-Amz-Date": "19990101T000000Z",
                "x-amz-security-token": "from-the-agent", "X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD",
                "Host": "evil.example", "X-Amz-Target": "Svc.Op", "Accept": "application/json"}
        _, headers = sign("POST", "svc.us-east-1.amazonaws.com", "/", "", mine, b"{}")
        self.assertEqual({k: v for k, v in headers.items() if k != "Authorization"}, {
            "Host": "svc.us-east-1.amazonaws.com", "X-Amz-Date": "20150830T123600Z",
            "X-Amz-Target": "Svc.Op", "Accept": "application/json"})
        self.assertIn("SignedHeaders=host;x-amz-date;x-amz-target,", headers["Authorization"])
        self.assertEqual(headers, sign("POST", "svc.us-east-1.amazonaws.com", "/", "", {
            "X-Amz-Target": "Svc.Op", "Accept": "text/plain"}, b"{}")[1] | {"Accept": "application/json"})
        self.assertNotEqual(signature(headers), signature(  # the body is part of the signature
            sign("POST", "svc.us-east-1.amazonaws.com", "/", "", mine, b"{} ")[1]))

    def test_path_and_query_go_out_in_the_form_that_was_signed(self):
        target, plain = sign("GET", "svc.us-east-1.amazonaws.com", "/a%20b/%7Ec:d", "z=%7e&a=b+c&a=a%2Fb&flag")
        self.assertEqual(target, "/a%20b/~c%3Ad?a=a%2Fb&a=b%2Bc&flag=&z=~")
        # Another spelling of the same request signs the same.
        self.assertEqual(sign("GET", "svc.us-east-1.amazonaws.com", "/a b/~c%3ad", "flag=&a=a%2fb&z=~&a=b%2Bc"),
                         (target, plain))
        # S3 signs the path as sent and carries the body's hash; every other service escapes it again.
        target, s3 = sign("PUT", "b.s3.us-east-1.amazonaws.com", "/a%20b", "", {}, b"data", service="s3")
        self.assertEqual((target, s3["X-Amz-Content-Sha256"]), (
            "/a%20b", "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7"))
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date,", s3["Authorization"])
        self.assertNotEqual(signature(s3), signature(sign("PUT", "b.s3.us-east-1.amazonaws.com", "/a%20b", "", {},
                                                          b"data", service="s3x")[1]))

    def test_route_and_key_forms(self):
        self.assertEqual((sigv4.scope(fake_sts.AUTH), sigv4.role(fake_sts.AUTH)),
                         (("us-east-1", "aws-mcp"), fake_sts.ROLE))
        self.assertIsNotNone(sigv4.scope("sigv4:us-gov-west-1/s3@arn:aws-us-gov:iam::123456789012:role/path/to/Role"))
        # No route signs with the stored user key itself: a role is always named.
        for bad in ("sigv4:", "sigv4:us-east-1", "sigv4:us-east-1/aws-mcp", "sigv4:us-east-1/aws-mcp@",
                    "sigv4:us-east-1/s3@arn:aws:iam::123456789012:user/someone",
                    "sigv4:us-east-1/s3@arn:aws:iam::1234:role/short", "sigv4:US/s3@" + fake_sts.ROLE,
                    "sigv4:a/b/c@" + fake_sts.ROLE, fake_sts.AUTH + "\n", fake_sts.AUTH + " x", "Bearer {}", None, 7):
            self.assertIsNone(sigv4.scope(bad), bad)
        key = ("AKIAIOSFODNN7EXAMPLE", KEY[1])  # a real ID is 16 characters or more; the test suite's is not
        self.assertEqual(sigv4.split_key(" %s:%s\n" % key), key)
        for bad in (key[0], key[1], ":" + key[1], key[0] + ":", "a:b", "%s:%s:x y" % key, "%s:%s" % KEY, None):
            self.assertIsNone(sigv4.split_key(bad), bad)

    def test_a_route_outside_aws_signs_with_its_stored_key_and_never_for_aws(self):
        auth = "sigv4-key:auto/s3"
        self.assertEqual((sigv4.scope(auth), sigv4.role(auth), sigv4.role(None)), (("auto", "s3"), None, None))
        for bad in ("sigv4-key:", "sigv4-key:auto", "sigv4-key:AUTO/s3", "sigv4-key:auto/s3@" + fake_sts.ROLE,
                    "sigv4-key:auto/s3\n"):
            self.assertIsNone(sigv4.scope(bad), bad)
        for aws in ("https://s3.us-east-1.amazonaws.com", "https://bucket.s3.cn-north-1.amazonaws.com.cn",
                    "https://amazonaws.com", "https://aws-mcp.us-east-1.api.aws", "https://x.lambda-url.us-east-1.on.aws"):
            self.assertIn("takes a role", sigv4.key_problem(auth, aws), aws)
        for other in ("https://account.r2.example.com", "https://notamazonaws.com", "https://files.lan:9000",
                      "https://amazonaws.com.example.net"):
            self.assertIsNone(sigv4.key_problem(auth, other), other)
        self.assertIsNone(sigv4.key_problem(fake_sts.AUTH, "https://s3.us-east-1.amazonaws.com"))  # a role may
        sts = fake_sts.Sts()
        roles = sigv4.Roles(sts)
        self.assertEqual(roles.creds("files", auth, " 0a1b2c3d4e5f:lower/Case+secret=\n"),
                         ("0a1b2c3d4e5f", "lower/Case+secret=", "", float("inf")))
        for bad in ("one-fixed-token", "id:short", ":secret-secret", "", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                roles.creds("files", auth, bad)
        self.assertEqual(sts.asked, [])  # no token service is asked: there is no role

    def test_the_stored_key_only_fetches_the_role(self):
        sts = fake_sts.Sts()
        self.assertEqual(sigv4.assume_role(fake_sts.AUTH, fake_sts.STORED, sts, "aws mcp!", NOW),
                         (*fake_sts.TEMP, NOW + 3600))
        method, target, body, headers = sts.asked[0]
        self.assertEqual((sts.host, method, target), ("sts.us-east-1.amazonaws.com", "POST", "/"))
        self.assertEqual(dict(urllib.parse.parse_qsl(body.decode())), {
            "Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": fake_sts.ROLE, "DurationSeconds": "3600",
            "RoleSessionName": "valetkey-aws-mcp-"})
        self.assertEqual(headers, sigv4.sign("POST", sts.host, "/", "", {
            "Content-Type": "application/x-www-form-urlencoded"}, body, *fake_sts.USER, "us-east-1", "sts", NOW)[1])
        self.assertNotIn(fake_sts.USER[1], repr(sts.asked))  # the secret signs; it is never sent

        other = "AKIAIOSFODNN7REPLACED:" + fake_sts.USER[1]
        for auth, stored, code, bad_key in ((fake_sts.AUTH, other, "InvalidClientTokenId", True),
                                            (fake_sts.AUTH + "-other", fake_sts.STORED, "AccessDenied", False)):
            with self.assertRaises(sigv4.Refused) as refused:
                sigv4.assume_role(auth, stored, sts)
            self.assertEqual((refused.exception.code, refused.exception.bad_key), (code, bad_key))
        with self.assertRaises(sigv4.Refused) as refused:  # an answer without credentials is no answer
            sigv4.assume_role(fake_sts.AUTH, fake_sts.STORED, fake_sts.Sts(ends=""))
        self.assertEqual(refused.exception.code, "")
        asked = len(sts.asked)
        with self.assertRaises(ValueError):  # not a key: nothing is sent
            sigv4.assume_role(fake_sts.AUTH, "one-fixed-token", sts)
        self.assertEqual(len(sts.asked), asked)

    def test_role_credentials_are_kept_until_five_minutes_before_they_end(self):
        sts, now = fake_sts.Sts(), [NOW]
        roles = sigv4.Roles(sts, lambda: now[0])
        for now[0] in (NOW, NOW + 60, NOW + 3299):
            self.assertEqual(roles.creds("aws", fake_sts.AUTH, fake_sts.STORED)[:3], fake_sts.TEMP)
        self.assertEqual(len(sts.asked), 1)
        now[0] = NOW + 3301
        roles.creds("aws", fake_sts.AUTH, fake_sts.STORED)
        self.assertEqual(len(sts.asked), 2)
        now[0] = NOW
        roles.creds("other", fake_sts.AUTH, fake_sts.STORED)  # each route asks for its own
        self.assertEqual(len(sts.asked), 3)
        with self.assertRaises(sigv4.Refused):  # a replaced key is asked about at once
            roles.creds("aws", fake_sts.AUTH, "AKIAIOSFODNN7REPLACED:" + fake_sts.USER[1])
        self.assertEqual(len(sts.asked), 4)
        self.assertTrue(sts.asked[0][2].endswith(b"RoleSessionName=valetkey-aws"))


if __name__ == "__main__":
    unittest.main()
