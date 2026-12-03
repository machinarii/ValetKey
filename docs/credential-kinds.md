# Credential kinds

Services ask for their key in different ways. This page lists the ways ValetKey handles, how to
set each one up, and what stays out of reach. In every case the agent machine holds no key: the
broker adds it, or the bellhop runs the tool.

To add a tool step by step, use the [recipe](recipe-new-tool-with-credential.md). For the short
table of what works, see the [README](../README.md#what-works-with-valetkey).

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

## How these are sent

fnox swaps a fixed key into one header on port 443, and the read service never sees the value.
For everything else on this page except a header of its own (two keys, a key in the address,
another port, a certificate file), the read service reads the value from the vault, adds it and
connects straight to the service. The entry page's check of a new key does not test routes with
two keys or on your own network.
