# Pair an authenticator and approve an API route

ValetKey uses two separate links. A broker administrator issues a **pairing link** for one approver device. An agent requests an **approval link** for one proposed route. The ordinary credential entry page still handles key storage.

## Choose the request type

Open the broker’s HTTPS address on an approved device to reach **Home** at
`/entry/home`. Sign in with your owner password and authenticator. Home shares the
same session with Requests, Connections, Sessions and Settings. The `v0.8.1` tag
predates Home. If the root address returns “not found”, open `/entry/` directly
for Requests and [update the broker](updating-valetkey.md#updating-the-broker-in-one-command).

Home lists pending approvals by the time left to review them, followed by credential
and session issues. Refresh the snapshot for current deadlines and reports. Select
an item to review the full request before acting. A missing report means the machine's
login status is unknown. Launch permission alone cannot tell you whether Claude is
running. If a section is unavailable, check its tab before treating the queue as clear.

The **Requests** page at `/entry/` combines credential entry, API and MCP reviews, bellhop requests and updates. The same sign-in covers [machine requests](machine-requests.md) and recent job activity. Open **Connections** to see pending and active jobs grouped by source machine. Select a job to review its scope in **Requests**.

The owner session, the deadline to review a request and the lifetime of an approved grant are separate. Signing out ends the browser session. Use the matching revoke control to stop future use of a machine grant.

## Pair once

1. On the trusted broker, install the matching broker services from a reviewed checkout with `sudo ./install.sh broker`. The QR page uses the distribution's `qrencode` package. On Debian or Ubuntu, install it with `sudo apt-get install qrencode`. The broker installer also includes it with `--with-deps`. The `./install.sh update` command refreshes the version CLI.
2. Choose the Tailscale machine name of an untagged approver device already listed in `/etc/valetkey-broker/entry.toml` under `owner_nodes`. To list one, for example your phone, run `sudo valetkey-broker approval add <its Tailscale name or address>` at the broker console; `sudo valetkey-broker approval devices` shows your own devices on the tailnet. Keep agents on separate machines in `routes.toml` under `security.agent_nodes`.
3. At the broker console run the following, substituting that device's name for `laptop`.

   ```sh
   sudo valetkey-broker approval pair laptop
   ```

4. Open the printed HTTPS link on that approver device over Tailscale within ten minutes. In your authenticator choose **Add account → Scan QR code**. Scan the QR shown on the approver device and enter the six-digit code on that same page. **Authenticator paired** confirms enrollment. The QR contains the shared TOTP secret. Keep it out of chat, screenshots, synced notes and agent sessions.

5. **First device only.** Set one ValetKey owner password for all current and future paired devices. Run this command in a private, unrecorded terminal on the trusted broker. Enter and confirm a unique password of 15 to 256 characters at the hidden prompts. Keep the password out of commands and chat.

   ```sh
   sudo valetkey-broker approval password
   ```

The broker renders the QR locally. Opening another pairing link for the same device cancels its pending link. To replace a lost generator, repeat the console command and confirm the new generator. The previous generator remains active until confirmation. For each additional device, repeat steps 2–4 and use the existing owner password. Each device has its own authenticator entry. Keep the broker clock and authenticator clock synchronized.

## Owner sign-in

Open `/entry/` or a direct review link over HTTPS on the paired device. Enter your ValetKey owner password, select **Continue**, then enter a fresh six-digit code for the displayed device within two minutes and select **Verify and sign in**. After pairing, wait for the authenticator to show a new code. You return to the requested page.

In [Settings](owner-settings.md), change the shared password, manage each device’s second factors, review signed-in devices and choose a time zone and session timeout. After the password, a registered passkey or a single-use recovery code can replace the authenticator code on that paired device.

The session starts after successful verification and expires after 10 minutes of inactivity by default. Credential entry, approvals, rejections, connections, sessions and agent access share that sign-in in the same browser. Opening or refreshing a console page or submitting a form restarts the idle timer. **Sign out** ends the current session. Other devices stay signed in until their own sessions expire. If a form expires, sign in again, review the request and submit it again. Restart any unfinished service sign-in. The broker never replays a submitted form after login.

**Updating an existing broker.** Update the entry service and approval worker together. Existing pairings carry over. Run step 5 once if the broker has no owner password. The web UI stays locked until the owner password is set. Initial QR pairing and the separate `valetkey-entry <id>` terminal workflow remain available on authorized devices.

**Recovery.** Repeat step 5 to reset a forgotten password. This ends all active web sessions and unfinished sign-ins across all devices. Five incorrect password attempts across paired devices pause password sign-in for five minutes. Failed authenticator attempts count separately for each device. Replace a lost authenticator with steps 3 and 4.

## Approve a route

For a fixed key already stored in the correct Vaultwarden collection, run this on the agent that will use it. Routes send the key as a Bearer token unless you ask for Basic (below). Use the provider's documented HTTPS origin, methods and narrowest required paths.

```sh
valetkey-broker request-route reports --org local --item reports-api-key \
  --upstream https://api.example.com --method GET --path /v1/reports
```

Open the printed approval link on a paired approver device within fifteen minutes. Verify the requesting machine, vault item, provider domain, methods and path prefixes, including their descendants. The provider receives the credential when the agent uses this route. Choose **Approve this route** and wait for **Access approved**. A signed-out link takes you through [owner sign-in](#owner-sign-in) before showing the request. Open subsequent links in that same browser.

For a missing key, first file `valetkey-broker request` and use the broker's separate entry page or `valetkey-entry <id>` in the owner's private terminal. When the route is active, check storage and access with `valetkey-broker check local reports-api-key`. Verify upstream authentication with a harmless allowed call. For a service you sign in to instead of pasting a key, see [Services you sign in to](oauth-sign-in.md).

### Services that use HTTP Basic

Some services take the key as a Basic user name with an empty password. The broker sends a stored
value as it is, so the vault must hold the encoded form. Ask for both with the two `basic` options:

```sh
valetkey-broker request motion-api-key-basic --org local --purpose "Motion API" --encode basic
valetkey-broker request-route motion --org local --item motion-api-key-basic --auth basic \
  --upstream https://api.example.com --method POST --path /graphql
```

On the entry page you paste the key as the service shows it; the broker stores base64 of the key
and a colon. The approval page then says the key is sent as "Basic (stored value)".

### AWS services

AWS takes a signature on every request, not a fixed key. Ask for the route with
`--auth sigv4:REGION/SERVICE@ROLE_ARN`; the broker then signs each request itself, as that IAM
role. The approval page says "AWS signature made by the broker as the role …". See
[AWS services (SigV4)](aws-sigv4.md).

### Rejecting a request

Every approval page has a **Reject** button under the approve button. It requires the same active
session as approval. The request leaves the waiting list, and its page says "Rejected".
The same request from the same machine is refused with "the owner rejected this request" until
the rejected one would have run out: 15 minutes for a route, a join or a bellhop command, a week
for a tool update or an MCP tool list. A request that differs in any detail is a new request.

### Bellhop commands

The same page approves one more command for a tool on the [bellhop](../bellhop/README.md#approving-a-new-command-on-the-web):
the agent runs `valetkey-bellhop --propose`, and the page shows the tool, the command, the machine
that asked and the reason. Such an approval changes no route and installs nothing; the bellhop
fetches it. List and withdraw them with `sudo valetkey-broker approval commands` and
`sudo valetkey-broker approval remove-command ID`.

A newer release of a tool on the bellhop is approved here too. The bellhop proposes it by
itself, so it is listed on the entry page under "Waiting for your approval" for a week.
See [Tool updates](../bellhop/README.md#tool-updates).

## When a check says not-allowed

`not-allowed` means the machine that ran `valetkey-broker check` has no active access to that item.
The broker answers before it looks in the vault, so a stored item and an absent one get the same
answer. It gives no reason to move, re-enter or rotate a key.

1. If you know the name of an existing route for the item, run `valetkey-broker join-route <route>`.
   A `404` means no joinable API route has that name. A route name can differ from its item name.
2. If you know the item but no route, run `valetkey-broker request-route`. If you are unsure of the
   item name, ask the owner, who can look it up in the vault.
3. The owner opens the approval link and approves. Until then the check keeps saying `not-allowed`.
4. Repeat the check. `ok` means the value is stored and this machine may use it; `missing` now
   does mean it is not stored.
5. Verify that the service accepts the key with a harmless call the route permits.

## Join a route another machine already uses

When a route exists for one machine and another machine needs the same key on the same service,
run this on the machine that needs it:

```sh
valetkey-broker join-route reports
```

The approval page says which machine asks, which key the route sends to which address, how the key
is sent and which machines already use it. Approving adds only that machine to the route. Its
address, key, auth format, methods and paths stay as they are, so this also works for routes you
wrote by hand with another auth format, such as Basic.

The join is kept as `/etc/valetkey-broker/approved-routes.d/<route>+<machine>.json`. It applies only while the
route keeps the same org, key, address and auth format it had when you approved it. If you later
point the route at another address or key, the joined machine loses it until it asks again. Paths
and methods you change by hand apply to every machine on the route, joined ones included. A join
cannot add a machine to a model route.

## An MCP route limited to some tools

A route to an MCP server lets the machine call every tool the key allows, unless you limit it:

```sh
valetkey-broker request-route notes --org local --item notes-api-key \
  --upstream https://mcp.example.com --method POST --path /mcp --tools read-only
```

`--tools read-only` allows only the tools the server itself labels read-only (`readOnlyHint`); the
broker asks the server for its tool list every ten minutes and refuses every call when it cannot
get it. `--tools search,fetch` allows exactly those names. In `routes.toml` the same setting is
`tools = "read-only"` or `tools = ["search", "fetch"]`. The approval page shows the limit.

The broker reads each request before it forwards it. A call to another tool gets an MCP error that
names the tool, and the audit line says `tool refused: <name>`. A request that is not JSON-RPC, or
that repeats a key, is refused. The machine still sees the full tool list; the limit is on calling.
The read-only labels are the server's own word, so for a service you do not trust, name the tools.

## When an MCP server changes its tools

A service can add a tool to its MCP server at any time, and a route that is not limited then
lets the machine call it. You can make the broker hold new tools back until you have seen them.

1. Once a day (and five minutes after it starts) the broker asks each MCP route's server for its
   tool list.
2. A list you have not approved shows on the entry page under "Waiting for your approval", for
   example a card `route notes` with the row "Tools: 9 to approve, 4 can change data" and a Review
   button. No agent hands you this link.
3. The approval page shows the tools with the server's own labels: read only, or can change or
   delete. For a later change it shows what was added, what was removed and which labels changed.
   Approve during your owner session.
4. From then on the broker refuses a call to any tool that is not on the approved list. The MCP
   error says the tool is new and waits for you, and the audit line says `tool refused: <name>`.

Nothing is held back on a route until you approve its first list, so routes work as before until
then. Approving takes effect at once, with no restart. A `--tools` limit on the route still
applies on top. To stop holding tools back on a route, delete its list at the broker console:

```sh
sudo rm /etc/valetkey-broker/approved-routes.d/notes.tools
```

Limits:

- A new tool can be called until the next daily look only if you have not approved a list yet.
  After a first approval it is refused from the moment the server adds it.
- The list is tool names. A tool that keeps its name but changes what it does, its description or
  its label is not refused; a changed label is shown to you at the next look.
- A server with more than 300 tools, or a tool name longer than 64 characters or with unusual
  characters, is not offered for approval.
- Routes that sign in with OAuth are not looked at.
- A proposal waits a week. A newer list replaces the one that waits.

## Access that ends by itself

The approval page asks how long the access lasts: until you remove it (the default), 1 hour,
8 hours, 1 day, 7 days or 30 days. Choose a limit for a route that can write or delete, or for a
job that is done in an afternoon.

When the time is up the broker refuses the route's calls with "the owner's approval of this route
has ended", and `valetkey-broker check` reports the key as `not-allowed` for that machine. The
machine can ask again with the same `request-route` or `join-route` command. A limited route ends
for every machine on it, also for machines that joined it later; a limited join ends for that
machine only.

A limited approval is kept as `<route>.grant` (or `<route>+<machine>.grant`) with its end time. A
broker version from before 0.6 reads only the `.json` files, so if you roll back, a limited
approval is gone rather than permanent. An AWS route is kept as `<route>.grant2` for the same
reason: a version that does not know AWS routes never reads it. From 0.7, a route with a key in a header
of its own or in the address, a second key, a token the broker fetches or storage signed with its
own key is kept as `<route>.grant3`.

## broker operations

The worker installs new bearer API grants, and joins to existing API routes, for the requesting machine only. It stores grants in `/etc/valetkey-broker/approved-routes.d` and leaves the administrator's TOML in place. Bearer and Basic are supported; manual routing remains available for other authentication schemes. To revoke a web grant or a join, the administrator removes its JSON file and runs `sudo valetkey-broker routes install <org>` and verifies denial from the affected agent. Restrict root access to this directory and the broker. Keep the vault, hypervisor, broker and approver device outside agent control.

If activation fails, check `systemctl status valetkey-broker-approval.service`, `systemctl status valetkey-broker-activate@local.service` (or `infra`) and `sudo valetkey-broker check <org>` at the trusted broker console. An interrupted installation is rolled back when the worker starts, and again before the next route approval. The approval page then shows the route as **Not installed**. The usual cause is a key that fails `sudo valetkey-broker check <org>`: every key of the org must pass before a route is added. Fix what it reports, then file a fresh request. While a rollback is still pending, other route approvals wait for it; pairing, updates and bellhop approvals do not. The worker's private database and its encrypted master credential together protect authenticator enrollments. Protect both when backing up the broker.
