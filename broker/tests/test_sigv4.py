"""The SigV4 signer against signatures AWS publishes, with AWS's own example key (not a real one)."""
import calendar
import unittest

from broker.brokerlib import sigv4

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
        self.assertEqual(sigv4.scope("sigv4:us-east-1/aws-mcp"), ("us-east-1", "aws-mcp"))
        for bad in ("sigv4:", "sigv4:us-east-1", "sigv4:us-east-1/", "sigv4:US/s3", "sigv4:a/b/c",
                    "sigv4:a/b\n", "Bearer {}", None, 7):
            self.assertIsNone(sigv4.scope(bad), bad)
        key = ("AKIAIOSFODNN7EXAMPLE", KEY[1])  # a real ID is 16 characters or more; the test suite's is not
        self.assertEqual(sigv4.split_key(" %s:%s\n" % key), key)
        for bad in (key[0], key[1], ":" + key[1], key[0] + ":", "a:b", "%s:%s:x y" % key, "%s:%s" % KEY, None):
            self.assertIsNone(sigv4.split_key(bad), bad)


if __name__ == "__main__":
    unittest.main()
