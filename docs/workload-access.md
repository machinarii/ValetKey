# Isolated agent sessions

Use this mode when a single agent needs temporary access to a subset of existing API routes. Put each agent on a dedicated VM with its own Tailscale device ID. Two processes on one machine can use the same grant. Giving Claude and Codex different labels on a shared VM does nothing to separate their privileges.

The mode is optional. Enabling it affects **every request through this broker front door**. Start on a staging broker with synthetic services. Keep a trusted console open while testing.

## 1. Define the boundary

1. On the broker, register the isolated machine in `[security].agent_nodes`. Give it only the required API routes. Never include it among owners or trusted raw consumers. Use a dedicated, locked-down approver device.
2. Keep existing machines on their current policy by explicitly pinning them in `[passthrough]`. This includes **every** approver and each existing client that needs entry, setup-token or other non-API paths. A passthrough pin preserves normal broker checks. It adds no session requirement. Never put a session-controlled machine there.
3. Record each stable node ID from the trusted tailnet administration plane. Verify the device, its owner and its DNS name. A replaced device needs a new pin. The policy rejects repeated IDs, unknown bundles and agents sharing a node.
4. On the broker, create root-owned `/etc/valetkey-broker/workloads.toml` with mode 0600. Replace all example IDs. In this example `[api.reports]` already allows GET from `review-vm` in the local organization.

```toml
[passthrough]
approver = "nExampleApprover"
existing-client = "nExampleExisting"

[agents.reviewer]
node = "review-vm"
stable = "nExampleReviewer"
bundles = ["review"]

[bundles.review]
routes = ["local/reports"]
methods = ["GET"]
```

Every listed method must be allowed on every route in the bundle. Reuse a bundle by assigning it to another isolated agent already on the underlying routes. Existing path, tool, node and expiry checks still apply. An isolated agent cannot use entry, jobs, checks, raw values or the Claude setup-token exception through this front door. Leave machines that rely on those features on their existing path until you have a verified replacement.

## 2. Enable and verify

Use the updated broker services together, with the approval worker running and an approver already paired. From a trusted checkout on the broker, run the offline preflight. It reads policy files only. It cannot verify that the device IDs belong to the intended machines.

```sh
sudo python3 -I broker/tools/check-workloads.py
```

After it passes, add a dedicated systemd drop-in named `workloads.conf` under `/etc/systemd/system/valetkey-broker-front.service.d/`. Leave the approval key drop-in in place.

```ini
[Service]
Environment=VALETKEY_WORKLOADS=1
```

Run `sudo systemctl daemon-reload && sudo systemctl restart valetkey-broker-front`. Any nonempty value enables enforcement. A missing worker, invalid policy, failed identity lookup or missing pin blocks requests. The worker reads the policy for every decision. The extra local RPC and fresh Tailscale lookups add latency. Test load before expanding the rollout.

1. From the isolated machine, call a harmless synthetic endpoint before starting a session. Expect 403.
2. On the approver, open **Requests → Agent access and history**. Check the machine, route and method. Start a 15-minute or one-hour session. The owner’s idle timeout is independent of the agent session.
3. Repeat the permitted request and check the synthetic response. Confirm a different route, organization and method remain unavailable.
4. Revoke the grant and confirm the next request fails. Revocation cannot recall data or stop an in-flight request. A changed policy binding ends a session when next evaluated. The read service rejects a mismatched route snapshot.
5. Verify the other pinned machines separately. The front door controls only traffic that reaches it. Block other direct paths in the network policy.

For recovery, isolate the affected agent VMs or remove their underlying API access **before** disabling the drop-in. Removing the drop-in and restarting after daemon-reload restores ordinary route access. Revoke sessions before a planned rollback. If locked out, correct the policy from the trusted broker console.

## What the dashboard measures

The worker stores the latest 10,000 session and access decisions in its private SQLite database. The dashboard shows the latest 60. It records time, actor, agent, action, recognized method and route or bundle. Expiry is recorded on the next evaluation. Unknown path text, request bodies, headers, query strings and credentials stay out of this history. This is local operator history. Administrators can modify it.

The inventory covers configured API and model routes. It shows credential references, source, global route expiry and last admission. It flags 30 days without observed admissions, starting with the first observation of that route configuration. A change to the route resets that observation window. A quiet route may share its item with other consumers. Review those consumers before retiring anything. Nothing is deleted automatically. Admission does not prove the path passed subsequent checks or that a credential worked. Raw reads, other front doors and off-broker use are outside this inventory.

## Limit outbound traffic on Linux

For a dedicated, unprivileged Linux UID on a VM using the kernel Tailscale interface, generate nftables rules on the trusted administration side. Substitute the actual UID and broker tailnet IPv4. The generator prints rules without changing networking.

```sh
python3 -I broker/tools/workload-egress.py 1500 100.64.0.10 > agent-egress.nft
```

On the isolated VM, have the administrator review the generated file, run `sudo nft --check --file agent-egress.nft`, then `sudo nft --file agent-egress.nft` once before launching the agent. Include the reviewed table in the host's persistent firewall configuration. Map the broker DNS name to the pinned address in the administrator-managed hosts file so TLS hostname verification stays enabled. Validate broker HTTPS and a denied connection to a synthetic second host, including after reboot.

The rule drops other IPv4 and IPv6 output owned by that UID, including local DNS, localhost and direct model sign-in. Keep Tailscale and management processes on separate accounts. Restrict other local proxies, Unix sockets, inherited sockets, privilege changes and alternate network namespaces. Use an independent VM firewall for a stronger boundary. Stop the agent before removing its dedicated table with `sudo nft delete table inet valetkey_1500` for the example UID. Never flush the host ruleset.

## Optional Infisical reports

Vaultwarden remains the default. The optional source handles an exact GET returning JSON, such as a PostgREST view served by a dedicated read-only database role. Set row and column restrictions at the database. The broker accepts no SQL, parameters, caller headers or body for these reports. The service must be trusted to return only approved data. Keep general database access on a separate trusted server.

Use a separate least-privilege Infisical machine identity per organization, limited to the intended project, environment and folder. The owner privately provisions its client secret as `infisical-identity-infra` or `infisical-identity-local` through normal broker entry. Keep it out of all routes. The read service rejects a binding that would expose this item. Use a distinct reference for the report itself. No copy of the report credential is required in Vaultwarden.

Example broker `routes.toml` addition, after registering the node:

```toml
[api.daily]
org = "infra"
item = "daily-reader"
upstream = "https://views.example.org"
auth = "Bearer {}"
methods = ["GET"]
paths = ["/daily"]
nodes = ["review-vm"]
infisical_report = true
```

Create `/etc/valetkey-broker/provider-infra.toml` owned by root and readable by the infra read service. Use the matching local filename and service for local routes. The identity ID is public metadata. The secret field below is the **Infisical item name**.

```toml
host = "infisical.example.org"
clientId = "example-client-id"
projectId = "example-project-id"
environment = "qa"
secretPath = "/reports"

[bindings.daily]
upstream = "https://views.example.org"
item = "daily-reader"
auth = "Bearer {}"
path = "/daily"
secret = "DAILY_READER"
```

Install the route using the normal broker route checks and restart the affected read service after provider edits. Every report requires a matching binding. A missing file, changed destination or mismatched binding fails startup. Test in staging first. The check command reports `external` for an authorized reference and exits nonzero until independently verified by an actual report call. An isolated session can use the report after the owner adds `infra/daily` to its bundle.

The broker uses [Universal Auth and the v4 secrets API](https://infisical.com/blog/n8n-secrets-management) over verified HTTPS. It retrieves the current secret on each request. Redirects, oversized responses, non-JSON results and upstream errors are withheld. Keep reports below 256 KiB. Never point the route at an echo or credential-management endpoint.

For automatic rotation, configure [scheduled rotation in Infisical](https://infisical.com/docs/documentation/platform/secret-rotation/overview) for a supported upstream. Verify the same report before and after a rotation. For dynamic access, set the same `client-credentials:https://auth.example.org/token` auth in both files and use a provider item holding the OAuth client pair. Existing broker token minting refreshes the short-lived token and detects a changed source. These flows do not rotate arbitrary Vaultwarden items or issue SQL logins.

## Broker certificate

The existing weekly Tailscale renewal service now checks the certificate chain, host, key match and at least seven days of remaining validity before replacing the live files. It requires OpenSSL, Python and the system CA bundle. Check `systemctl status valetkey-broker-cert.timer` and the latest service result on the broker. Investigate failures before expiry. This covers the broker HTTPS endpoint only.
