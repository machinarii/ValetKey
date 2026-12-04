# AWS services (SigV4)

AWS takes no fixed key in a header. Every request carries a signature made with a secret access
key, so an ordinary route, where the broker puts a stored value into a header, cannot reach AWS.
A SigV4 route makes the broker do the signing: the agent sends a plain request with no key, the
broker signs it and sends it to AWS. The agent never holds any part of a key.

For storage that speaks S3's protocol outside AWS (Cloudflare R2, Backblaze B2, MinIO), see
[S3-compatible storage outside AWS](credential-kinds.md#s3-compatible-storage-outside-aws).

The broker signs as an **IAM role**, never with the stored key itself. The stored key belongs to
an IAM user who may do one thing: assume that role. Why: the holder of a user's key can ask AWS
for temporary credentials of its own, and
[no policy can block that](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getsessiontoken.html).
A role's credentials cannot make that call, so what the agent can do stays what the role's
policy says.

This is also how to use the [AWS MCP Server](https://docs.aws.amazon.com/aws-mcp/latest/userguide/getting-started-aws-mcp-server.html).
Its OAuth sign-in accepts only the clients and callback addresses AWS has approved, and private
addresses are excluded, so a [sign-in route](oauth-sign-in.md) cannot register there
([AWS's list](https://docs.aws.amazon.com/signin/latest/userguide/aws-mcp-server.html#supported-redirect-uris)).

## Set it up

1. **The owner creates a role and a user in AWS.** The examples use account `123456789012`, the
   role `agent-mcp` and the user `valetkey-broker`.

   - The role gets the narrowest permissions policy that covers what the agent may do. Read
     [Limits](#limits) first: this policy is what holds the agent back. Its trust policy names
     the user and nobody else:

     ```json
     {
       "Version": "2012-10-17",
       "Statement": [{
         "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::123456789012:user/valetkey-broker"},
         "Action": "sts:AssumeRole"
       }]
     }
     ```

   - The user gets an access key and this one policy, nothing else:

     ```json
     {
       "Version": "2012-10-17",
       "Statement": [{
         "Effect": "Allow",
         "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::123456789012:role/agent-mcp"
       }]
     }
     ```

2. **The agent asks for the item**, then gives the owner the entry link:

   ```sh
   valetkey-broker request aws-mcp-key --org local --purpose "AWS MCP Server"
   ```

   The owner pastes both parts of the user's access key as one value, joined by a colon:
   `<access key ID>:<secret access key>`. One item, so the two parts always rotate together.
3. **The agent asks for the route**, naming the role, then gives the owner the approval link:

   ```sh
   valetkey-broker request-route aws-mcp --org local --item aws-mcp-key \
     --upstream https://aws-mcp.us-east-1.api.aws --method POST --path /mcp \
     --auth sigv4:us-east-1/aws-mcp@arn:aws:iam::123456789012:role/agent-mcp --tools read-only
   ```

4. **The owner approves it.** The approval page shows the role. The MCP client then uses
   `https://valetkey-broker.<tailnet>.ts.net/local/aws-mcp/mcp`, with no key and no headers.

`--auth sigv4:REGION/SERVICE@ROLE_ARN` names the region, AWS's signing name for the service (for
example `s3`, `ses`, `bedrock` or `aws-mcp`) and the role. The region must be the one in the
endpoint's address. The owner can also write the route in `routes.toml`:

```toml
[api.aws-mcp]
org      = "local"
item     = "aws-mcp-key"
upstream = "https://aws-mcp.us-east-1.api.aws"
auth     = "sigv4:us-east-1/aws-mcp@arn:aws:iam::123456789012:role/agent-mcp"
methods  = ["POST"]
paths    = ["/mcp"]
nodes    = ["devbox"]
```

### What the role needs for the AWS MCP Server

The AWS MCP Server has
[no IAM actions of its own](https://docs.aws.amazon.com/aws-mcp/latest/userguide/security_iam_service-with-iam.html).
It passes each call on to the AWS service behind it, and that service checks the role's policy
as it would for a direct call. So the role needs the actions of the services the agent should
use, for example `s3:GetObject` and `s3:ListBucket`, and nothing for the MCP server itself. The
`aws-mcp:InvokeMcp`, `aws-mcp:CallReadOnlyTool` and `aws-mcp:CallReadWriteTool` actions from
its preview no longer have any effect.

AWS adds two condition keys to every call that comes through one of its MCP servers:
`aws:ViaAWSMCPService` (true) and `aws:CalledViaAWSMCP` (`aws-mcp.amazonaws.com` for this
server). A policy can use them, for example to deny deletes that arrive that way.

AWS's guide does not state the signing name. `aws-mcp` is the name AWS's own
[proxy](https://github.com/aws/mcp-proxy-for-aws) signs with.

## What the broker does with a request

- It asks AWS's token service (`sts.<region>.amazonaws.com`) for the route's role, signing that
  one call with the stored key. It keeps the role's temporary credentials in memory, for this
  route only, and asks again five minutes before they end (they last one hour) or when the
  stored key changes.
- It drops the caller's own `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token` and
  `X-Amz-Content-Sha256` headers and sets its own.
- It signs the method, path, query, body, `Host`, `Content-Type` and every other `X-Amz-*` header
  as the role. The stored key is never used to sign the agent's request and is never sent.
- It sends the path and query in the same canonical form it signed, straight to AWS. Like a
  sign-in route, this does not go through fnox, which can only swap fixed values.
- It masks the role's temporary secret access key if a reply contains it.

Nothing is sent to the service when the role cannot be had:

| Reply to the agent | Cause |
|---|---|
| `502`, "not a signing key in the form…" | The stored value is not `<access key ID>:<secret access key>`. |
| `502`, "it refused the stored key" | AWS does not accept the key (deleted, deactivated, mistyped). The entry page then suggests replacing it. |
| `502`, "must let the stored key's user assume that role" | AWS knows the key, but the user's policy or the role's trust policy does not allow it. AWS's own code is shown, usually `AccessDenied`. |

A `403` from the service itself means the role's policy does not allow that action. It says
nothing about the stored key, so the key is not marked for replacement.

## Limits

- **The role's policy is the real limit.** For most AWS services the action is named in the
  request body or a header, not in the path, so a route's `paths` do not narrow what can be
  done. Whatever the role's policy allows, the agent can do. The broker does not look inside an
  MCP tool call either, beyond the tool's name.
- **Keep credential services out of the role.** Do not allow `sts:AssumeRole`, `iam:*` or
  Secrets Manager in the role's policy: a tool that runs AWS commands could use them to obtain
  other credentials. An agent cannot propose a route to STS, IAM or Secrets Manager; only the
  owner can add one in `routes.toml`.
- **A role is required.** A route without one is refused, and so is a role in another form than
  `arn:aws:iam::<account>:role/<name>`.
- **No external ID, no MFA.** The broker sends neither, so a trust policy that demands one
  refuses the role.
- **No China regions.** Their token service has another address, which the broker does not use.
- **Requests are held in memory to sign them**, up to the broker's 50 MB limit. Large S3 uploads
  do not fit.
- **The broker's clock must be right.** AWS refuses a signature more than five minutes off.
- **An approved AWS route is kept as `<route>.grant2`.** A broker version from before AWS routes
  does not read that file, so after a rollback the route is gone rather than a file that stops
  every route from loading.
- Tested against AWS's published signature examples and a synthetic token service, not against
  AWS itself.
