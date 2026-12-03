# AWS services (SigV4)

AWS takes no fixed key in a header. Every request carries a signature made with the secret access
key, so an ordinary route, where the broker puts a stored value into a header, cannot reach AWS.
A SigV4 route makes the broker do the signing: the agent sends a plain request with no key, the
broker signs it and sends it to AWS. The agent never holds any part of the key.

This is also how to use the [AWS MCP Server](https://docs.aws.amazon.com/aws-mcp/latest/userguide/getting-started-aws-mcp-server.html).
Its OAuth sign-in accepts only the clients and callback addresses AWS has approved, and private
addresses are excluded, so a [sign-in route](oauth-sign-in.md) cannot register there
([AWS's list](https://docs.aws.amazon.com/signin/latest/userguide/aws-mcp-server.html#supported-redirect-uris)).

## Set it up

1. **The owner creates the key in AWS.** Make an IAM user for this one use, attach the narrowest
   policy that covers it, and create an access key for that user. Read [Limits](#limits) first:
   the policy is what holds the agent back.
2. **The agent asks for the item**, then gives the owner the entry link:

   ```sh
   valetkey-broker request aws-mcp-key --org local --purpose "AWS MCP Server"
   ```

   The owner pastes both parts as one value, joined by a colon:
   `<access key ID>:<secret access key>`. One item, so the two parts always rotate together.
3. **The agent asks for the route**, then gives the owner the approval link:

   ```sh
   valetkey-broker request-route aws-mcp --org local --item aws-mcp-key \
     --upstream https://aws-mcp.us-east-1.api.aws --method POST --path /mcp \
     --auth sigv4:us-east-1/aws-mcp --tools read-only
   ```

4. **The owner approves it.** The MCP client then uses
   `https://broker.<tailnet>.ts.net/local/aws-mcp/mcp`, with no key and no headers.

`--auth sigv4:REGION/SERVICE` names the region and AWS's signing name for the service, for example
`s3`, `ses`, `bedrock` or `aws-mcp`. The region must be the one in the endpoint's address. The
owner can also write the route in `routes.toml`:

```toml
[api.aws-mcp]
org      = "local"
item     = "aws-mcp-key"
upstream = "https://aws-mcp.us-east-1.api.aws"
auth     = "sigv4:us-east-1/aws-mcp"
methods  = ["POST"]
paths    = ["/mcp"]
nodes    = ["devbox"]
```

## What the broker does with a request

- It drops the caller's own `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token` and
  `X-Amz-Content-Sha256` headers and sets its own.
- It signs the method, path, query, body, `Host`, `Content-Type` and every other `X-Amz-*` header.
- It sends the path and query in the same canonical form it signed, straight to AWS. Like a
  sign-in route, this does not go through fnox, which can only swap fixed values.
- It masks the secret access key if a reply contains it.

A stored value that is not `<access key ID>:<secret access key>` is refused with `502` and nothing
is sent.

## Limits

- **The IAM policy is the real limit.** For most AWS services the action is named in the request
  body or a header, not in the path, so a route's `paths` do not narrow what can be done. Whatever
  the key's policy allows, the agent can do.
- **Temporary credentials can leave through a tool.** AWS lets the holder of an IAM user's key ask
  STS for temporary credentials with the same permissions, and
  [policies cannot block that call](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getsessiontoken.html).
  An agent cannot propose a route to STS, IAM or Secrets Manager; only the owner can add one in
  `routes.toml`. But the broker does not look inside an MCP tool call, and a tool that runs AWS
  commands can make that call. Such credentials work from anywhere, outside the broker's tool
  limit and audit log. So give the key only what you would accept the agent doing on its own.
- **Long-lived IAM user keys only.** A session token is not supported, so a role cannot be used.
- **A refusal marks the key as suspect.** AWS answers `403` both for a bad key and for an action
  the policy does not allow, so the entry page may suggest replacing a key that is fine.
- **Requests are held in memory to sign them**, up to the broker's 50 MB limit. Large S3 uploads
  do not fit.
- **The broker's clock must be right.** AWS refuses a signature more than five minutes off.

Which IAM actions the AWS MCP Server needs is not covered here; see
[AWS's guide](https://docs.aws.amazon.com/aws-mcp/latest/userguide/getting-started-aws-mcp-server.html).
