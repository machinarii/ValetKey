# Credential kinds

[Multiline keys, certificates and pairs](#multiline-credentials-and-pairs)

Services ask for their key in different ways. This page lists the ways ValetKey handles, how to
set each one up, and what stays out of reach. In every case the agent machine holds no key: the
broker adds it, or the bellhop runs the tool.

To add a tool step by step, use the [recipe](recipe-new-tool-with-credential.md). For the short
table of what works, see [What works with ValetKey](what-works.md). For a tool that
wants the whole project folder, see [Tools that need the project folder](project-folder-tools.md).

## SSH keys and passwords

An owner can start an interactive [LAN SSH session](lan-ssh.md) from a trusted server
with `valetkey ssh ALIAS`. Each alias selects a pinned host and one [SSH key](lan-ssh.md#ssh-key) or password route.
An agent can [request one named command](lan-ssh.md#agent-requests) with
`valetkey-broker access ssh ALIAS COMMAND`. The owner approves each run.
Keep the trusted server separate from agent machines.

## A fixed key in the `Authorization` header

The ordinary route. `--auth bearer` is the default and sends `Authorization: Bearer <key>`;
`--auth basic` sends a stored Basic credential. In `routes.toml` the `auth` line holds any form
with one `{}`, for example `"token {}"` or `"Bot {}"`.

## A user name and a password (HTTP Basic)

Some services take the key as the user name of HTTP Basic, with no password: ask for the item
with `--encode basic` and the owner pastes the bare key. Others want a user name and a password,
for example an account's email address and an API token: ask with `--encode basic-pair`.

```sh
valetkey-broker request tickets-api-basic --org local --purpose "ticket API" --encode basic-pair
valetkey-broker request-route tickets --org local --item tickets-api-basic --auth basic \
  --upstream https://tickets.example.com --method GET --path /rest/api
```

The owner enters `name:password` in the one field (the password may itself hold a colon). The
vault stores the pair already encoded, and the route sends it as `Authorization: Basic …`.

## A fixed key in a header of its own

Many services name their own header: `xi-api-key`, `X-API-Key`, `x-goog-api-key`, `api-key`.
The key is sent as it is stored.

```sh
valetkey-broker request-route voice --org local --item voice-api-key \
  --upstream https://api.voice.example --method POST --path /v1 --header xi-api-key
```

`--header Authorization` sends the bare key in `Authorization`, for a service that wants no
`Bearer` in front. In `routes.toml`:

```toml
[api.voice]
org      = "local"
item     = "voice-api-key"
upstream = "https://api.voice.example"
header   = "xi-api-key"
auth     = "{}"
methods  = ["POST"]
paths    = ["/v1"]
nodes    = ["devbox"]
```

The caller's own header of that name is dropped, whatever its spelling.

## Two keys

Some services want a second key in a second header. Store each as its own item and name the
second with `--also HEADER=ITEM` (give it again for a third):

```sh
valetkey-broker request dd-api-key --org local --purpose "monitoring API"
valetkey-broker request dd-app-key --org local --purpose "monitoring API, application key"
valetkey-broker request-route monitor --org local --item dd-api-key --header DD-API-KEY \
  --also DD-APPLICATION-KEY=dd-app-key \
  --upstream https://api.monitor.example --method GET --path /api
```

In `routes.toml`: `also = { DD-APPLICATION-KEY = "dd-app-key" }`. Nothing is sent to the service
until every item is stored; the call answers `502` and names the missing one.

## A key in the address

A query parameter (`?key=…`, `?api_key=…`):

```sh
valetkey-broker request-route maps --org local --item maps-api-key --query key \
  --upstream https://maps.example.com --method GET --path /v1
```

The broker adds the parameter and drops the caller's own parameter of that name. For a remote
MCP server whose address carries the key, this is the route to use: point the client at
`https://<broker>/local/<route>/mcp` with no key in it.

A key that is part of the path is the owner's to write in `routes.toml`, because the route then
decides the shape of every address:

```toml
[api.bot]
org      = "local"
item     = "bot-token"
upstream = "https://api.chat.example"
prefix   = "/bot{}"            # the key goes here, in front of the caller's path
methods  = ["POST"]
paths    = ["/sendMessage"]    # checked against what the caller sent, without the prefix
nodes    = ["devbox"]
```

`https://<broker>/local/bot/sendMessage` becomes `/bot<key>/sendMessage` at the service. For a
webhook address that is a secret as a whole, store everything after the fixed part as the item,
use `prefix = "/services/{}"` and `paths = ["/"]`.

A key in an address is easier to leak than a key in a header: services log addresses and quote
them in errors and redirects. The broker masks the key in replies, plain and escaped, and never
writes a query string to its audit log. Prefer a header where the service offers one.

## A service on your own network

A route may name another port, and a certificate file for a service whose certificate no public
authority signed. Only the owner can write these; an agent cannot propose them.

```toml
[api.pve]
org      = "local"
item     = "pve-api-token"
upstream = "https://pve.lan:8006"
auth     = "PVEAPIToken=agent@pve!readonly={}"
ca       = "/etc/valetkey-broker/pve-ca.pem"   # the service's own certificate or its CA
methods  = ["GET"]
paths    = ["/api2/json/nodes"]
nodes    = ["devbox"]
```

The name in `upstream` must be one the certificate is issued for. The broker must be able to
reach the address: check its firewall and the tailnet policy.

## A token the broker fetches

Some services give no key that can be sent as it is. They give a secret that must first be
exchanged for a token that lasts about an hour. The broker does the exchange, keeps the token
until shortly before it ends, and sends it as `Authorization: Bearer <token>`. The stored secret
goes to the token service only: never to the route's service, and never to the agent.

Three kinds exist. Each is named in the route's `--auth` (or `auth =` in `routes.toml`).

### A client ID and a client secret (OAuth client credentials)

For an app registration that acts as itself, with no person signing in: Microsoft Graph and
Azure, Auth0, PayPal, Spotify and many more.

```sh
valetkey-broker request graph-client --org local --purpose "directory API, app registration"
valetkey-broker request-route directory --org local --item graph-client \
  --auth "client-credentials:https://login.example.com/TENANT/oauth2/v2.0/token?scope=https%3A%2F%2Fapi.example.com%2F.default" \
  --upstream https://api.example.com --method GET --path /v1.0/users
```

The owner enters `<client ID>:<client secret>` as one value. The address after
`client-credentials:` is the service's token address. If the service wants a `scope`, an
`audience` or a `resource`, add it after a `?`, escaped as in any address; those three are the
only additions. The broker sends the pair in a Basic header, as the standard asks.

### A Google service account

```sh
valetkey-broker request gcp-agent-key --org local --notes --purpose "storage, read only"
valetkey-broker request-route storage --org local --item gcp-agent-key \
  --auth google:https://www.googleapis.com/auth/devstorage.read_only \
  --upstream https://storage.googleapis.com --method GET --path /storage/v1
```

The owner pastes the service account's JSON key file into the request's field for several
lines. Separate several scopes with commas. The broker signs a short assertion with the key and
asks Google for a token; it always asks Google's own token address, whatever the file names.
What the agent can do is what the service account's roles and these scopes allow: keep both
narrow.

### A GitHub App

```sh
valetkey-broker request repos-app-key --org local --notes --purpose "GitHub App for the build agent"
valetkey-broker request-route repos --org local --item repos-app-key \
  --auth github-app:APP_ID/INSTALLATION_ID \
  --upstream https://api.github.com --method GET --path /repos/acme
```

The owner pastes the app's private key (the `.pem` file GitHub gave). The app ID, or the app's
client ID, and the installation ID are not secrets. The token has the permissions the
installation was given.

### Limits of fetched tokens

- An agent can propose a Google route only to a `*.googleapis.com` address and a GitHub App
  route only to `api.github.com`, and never to a service that hands out credentials (IAM,
  service account credentials, Secret Manager). The owner can write any route in `routes.toml`.
- A refusal by the service itself (`401` or `403`) does not mark the stored item for
  replacement: the token service accepted it. A refusal by the token service does.
- The token goes out as a Bearer token. Git over HTTPS with a GitHub App's token is not
  covered; use a [fixed token for git](git-through-the-broker.md).
- Keys must be RSA. Services that sign each request with an elliptic-curve key (App Store
  Connect, for example) are not covered.
- Signing uses Python's standard library. It is not constant-time, which is acceptable here:
  the broker signs only its own short assertions, a few times an hour.
- Tested against synthetic token services and with signatures checked by OpenSSL, not against
  the real services.

## S3-compatible storage outside AWS

Cloudflare R2, Backblaze B2, Wasabi, MinIO and others take AWS's request signature (SigV4) with
a fixed access key, and have no roles. The broker signs each request with the stored key:

```sh
valetkey-broker request files-s3-key --org local --purpose "object storage, one bucket"
valetkey-broker request-route files --org local --item files-s3-key --auth sigv4-key:auto/s3 \
  --upstream https://ACCOUNT.r2.example.com --method GET --method PUT --path /my-bucket
```

The owner enters `<access key ID>:<secret access key>` as one value. The part after
`sigv4-key:` is the region and the signing name the service's guide gives; for S3-compatible
storage the name is `s3`, and the region is often `auto` or `us-east-1`. Point the tool at
`https://<broker>/local/files` as its endpoint, with path-style addresses and any placeholder
key: the broker drops the caller's signature and makes its own.

- Make the key at the service as narrow as it allows: one bucket, read only where that is
  enough. The route's methods and paths narrow it further.
- AWS addresses are refused for this form. AWS takes a role: see [AWS services](aws-sigv4.md).
- The entry page checks only the key's form. The first request tests the key.
- A body is signed whole and held in memory, within the broker's body limit. Large uploads in
  parts work part by part; uploads that sign each chunk (`aws-chunked`) are not covered.
  In recent AWS SDKs and the AWS CLI, set `request_checksum_calculation = when_required`.
- Tested against synthetic services, not against the real ones.

## A sign-in with your own account (OAuth)

For a service with no key at all, where a person signs in: most remote MCP servers. The request
names the service's address with `--oauth`, the owner signs in on the entry page, and the route
uses `--auth oauth`. The broker keeps the token and renews it. A service that wants an app
registered by hand, or a client metadata document, works too: the owner enters the app's client
ID on the entry page. See [Services you sign in to](oauth-sign-in.md).

## How these are sent

fnox swaps a fixed key into one header on port 443, and the read service never sees the value.
For everything else on this page except a header of its own (two keys, a key in the address,
another port, a certificate file, a token the broker fetches, a request the broker signs), the read service reads the value
from the vault, adds it or exchanges it, and connects straight to the service. The entry page's check of a new key does not test routes with
two keys or on your own network.

## Multiline credentials and pairs

Update the broker services, agent and approver clients together. The Linux broker
uses OpenSSH and OpenSSL from its dependencies. Choose one request on the
requesting machine, substituting the approved item name.

```sh
valetkey-broker request lab-cert --org local --kind certificate --purpose "TLS certificate"
valetkey-broker request lab-tls --org local --kind certificate-bundle --purpose "TLS for the lab service"
valetkey-broker request lab-identity --org local --kind ssh-key --purpose "Dedicated SSH identity"
valetkey-broker request lab-service --org infra --kind json --purpose "Service account"
```

For [agent SSH jobs](lan-ssh.md#agent-requests), request the configured command
instead. The broker selects its item. Each kind requires a fresh inventory check.
The broker reuses a matching pending request or returns already stored. Typed
requests cannot replace existing items or use project subcollections.

Open the printed link on the separate approver device. Verify the requester,
organization and names. Select **Choose file**, drop a file on its field or paste text.
For passwords and single-line API keys, import one line per file. The page removes
one final LF or CRLF and refuses multiline files in those fields. Request a multiline
field for a private key, certificate or JSON document.
Use UTF-8 up to 32 KiB per field, with a combined 32 KiB limit for the leaf
and chain. Files stay in the page until submission. Use **Show** in private.
**Clear** empties one field. Alternatively run `valetkey-entry REQUEST_ID`
in an unrecorded approver terminal. Enter each block twice with a single
period on its own line after each copy. Enter just the period twice to skip
an optional block.

| Kind | What ValetKey stores |
| --- | --- |
| `certificate` | PEM certificate and optional intermediates, nearest issuer first, in `NAME/notes`. |
| `certificate-bundle` | Same certificate plus a matching unencrypted PEM private key in `NAME-key/notes`. Supply only missing items. The broker checks the pair against any existing component before writing. |
| `ssh-key` | One unencrypted OpenSSH private key in `NAME/notes`. Supply its public key to check the pair or leave it blank. The confirmation page shows the derived public key. |
| `json` | A JSON object in `NAME/notes`. Verify service-specific fields separately. |

The broker checks certificate dates and supplied issuer links. Verify the hostname
and trust anchor separately. Newly stored certificates use the earliest expiry
in the supplied chain. Home and Requests remind you during the last 30 days for
dated items. Dates do not revoke keys. Renew under a separate name and verify
the new consumer before retiring the old one. Storage grants no access.
Keep private keys and client certificates on the trusted side. Storing a pair
does not enable mutual TLS or SSH certificate login.
