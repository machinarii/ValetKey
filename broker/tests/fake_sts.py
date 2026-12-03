"""A synthetic answer from AWS's token service (STS), for tests of AWS routes."""
import urllib.parse

ROLE = "arn:aws:iam::123456789012:role/agent-mcp"
AUTH = "sigv4:us-east-1/aws-mcp@" + ROLE
USER = ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")  # AWS's documentation example key
STORED = "%s:%s" % USER
TEMP = ("ASIAIOSFODNN7EXAMPLE", "synthetic/temporary+secret/0123456789abcdef", "synthetic-session-token")


def error(code):
    return f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code></Error></ErrorResponse>".encode()


def answer(authorization, body, ends="2015-08-30T13:36:00Z"):
    """(status, XML): the role's temporary credentials for the documentation key, else a refusal."""
    asked = dict(urllib.parse.parse_qsl(body.decode()))
    if f"Credential={USER[0]}/" not in (authorization or ""):
        return 403, error("InvalidClientTokenId")
    if asked.get("Action") != "AssumeRole" or asked.get("RoleArn") != ROLE:
        return 403, error("AccessDenied")
    return 200, ("<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>%s</AccessKeyId>"
                 "<SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration>"
                 "</Credentials></AssumeRoleResult></AssumeRoleResponse>" % (*TEMP, ends)).encode()


class Sts:
    """Stands in for the HTTPS connection to the token service: `Sts()` is a `connect`."""
    def __init__(self, ends="2015-08-30T13:36:00Z"):
        self.asked, self.ends, self.host = [], ends, None

    def __call__(self, host):
        self.host = host
        return self

    def request(self, method, target, body, headers):
        self.asked.append((method, target, body, headers))

    def getresponse(self):
        status, data = answer(self.asked[-1][3].get("Authorization"), self.asked[-1][2], self.ends)
        return type("Reply", (), {"status": status, "read": staticmethod(lambda n=-1: data)})

    def close(self):
        pass
