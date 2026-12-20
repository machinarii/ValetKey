# Machine requests

An agent can ask another enrolled machine to perform a specific task. The owner reviews each request. The target must also run a worker that accepts that operation. Neither machine needs inbound access to the other.

For a LAN host that accepts SSH keys or passwords, use [owner-approved SSH commands](lan-ssh.md#agent-requests). Only the requesting agent needs the enrollment below. The separate trusted server runs `valetkey ssh ALIAS --work COMMAND` and never runs the agent worker.

## Before enabling requests

1. Update the broker and agent clients together. [Pair an approver and set the owner password](route-approval.md#pair-once).
2. List each participating machine in `[security].agent_nodes` in the broker's `routes.toml`. On the trusted broker, verify each peer's machine name and stable device ID against the Tailscale inventory. Use the peer's `ID` in `tailscale status --json`. A name or IP address alone is insufficient.
3. Create a root-owned file `/etc/valetkey-broker/agent-pins.json` on the broker with mode 0600. Replace both example IDs with distinct verified IDs.

```json
{"builder":"nOneCNTRL","worker":"nTwoCNTRL"}
```

Without this file no machines are enrolled. Each process on a machine shares that machine's identity. Use separate machines when two agents require different permissions.

Open **Connections** to see pending and active jobs grouped by source machine. Select a job to review it in **Requests**. Check both machines, scope and expiry before approving. The browser session and the lifetime of an approved job are independent.

For directional messages, task delegation and notifications, see [Communication permissions](communication-permissions.md).

## Ask for a machine job

Run each example on the machine in the From column. Each command creates a separate request. Keep the returned ID for status checks. Do not repeat a rejected request.

| Request | From | Command | Result |
|---|---|---|---|
| Machine health | Builder | `valetkey-broker access health worker` | Online or busy based on one-minute load versus CPU count |
| Service status | Worker | `valetkey-broker access service builder ssh.service` | Active, inactive or unknown from systemd |
| Diagnostic command | Builder | `valetkey-broker access command worker disk-check` | Low if less than 10% of root disk space is free, otherwise OK |
| Clock check | Worker | `valetkey-broker access command builder clock-sync` | Sync status from timedatectl |
| Background check | Builder | `valetkey-broker access automation worker health --minutes 15` | Repeats after completion at 5, 15 or 30 minute intervals. Also supports disk-check and clock-sync |
| Resource request | Builder | `valetkey-broker access resource worker gpu` | One cooperative slot per target and resource, CPU or GPU |

On the target, run the worker with only the operations needed. Each invocation takes at most one matching approved job unless you add `--watch`. The watch loop polls every 30 seconds. Stop it with Ctrl+C. A worker does not start automatically.

```sh
# Worker
valetkey-broker access work --accept health --accept command:disk-check
valetkey-broker access work --accept automation:health --accept resource:gpu --watch

# Builder
valetkey-broker access work --accept service:ssh.service
valetkey-broker access work --accept command:clock-sync
```

Service checks use `/usr/bin/systemctl` and require the exact systemd unit name. Clock checks use `/usr/bin/timedatectl`. Choose the actual unit on your target. A scheduled clock check requires the same Linux tools.

The requester can check progress with `valetkey-broker access status REQUEST_ID`. A waiting job does not establish whether a target is down or simply has no matching worker. Results are self-reported. A reservation coordinates participating clients only. It neither allocates hardware nor gives access to the GPU, CPU, filesystem or a remote terminal. No command accepts caller-supplied shell text or returns stdout.

## Transfer one public artifact

Use only public, non-sensitive data. The broker does not classify files. Never use this path for credentials, private data or a project directory. The owner should verify the digest against an independently known artifact before approving.

1. On Builder, place a 1–24,576 byte regular file named `sample.bin` in `~/.local/share/valetkey/outbox/`. The client rejects links, paths and files owned by another user.
2. Run `valetkey-broker access transfer worker sample.bin`. Only the digest and byte count accompany the request.
3. After approval run `valetkey-broker access upload REQUEST_ID sample.bin` on Builder. A changed digest requires a new request. File bytes wait in approval-worker memory. Restarting that worker loses queued bytes.
4. On Worker run `valetkey-broker access work --accept transfer`. The worker verifies the digest and writes `~/.local/share/valetkey/inbox/DIGEST.bin` with private permissions and exclusive creation. It never opens the artifact for execution. An existing file is left untouched.

## Expiry and audit

Pending machine requests expire after 30 minutes. Machine jobs expire one hour after approval. The target must claim a job before it can report a result. Each claim can complete once. A lost claim stays running until revocation or expiry, avoiding automatic repeat execution. Only approved recurring checks run again.

On **Requests**, go to **Active access**. Open **Revoke access** on the job and select **Confirm revocation** to prevent subsequent claims and results. This cannot stop a check already running, recall a file already delivered, or undo external effects. The broker checks machine job expiry and device bindings on each operation. Removing or replacing a pin invalidates live jobs on the next check. Ordinary API grants remain independent.

**Recent machine activity** shows the last 50 job events. The approval database keeps request metadata, scopes, decisions and typed outcomes. Device status, scope names and digests may themselves be sensitive. Keep the database and backups on the trusted broker. A compromised peer can misreport outcomes or impersonate another process on its own machine.

## Troubleshooting

| What you see | What to check |
|---|---|
| The CLI does not recognize `access` | Check the agent client version and `valetkey-broker role`. Refreshing version commands alone does not install the agent client. |
| No machine requests appear | Sign in on the paired device, open **Requests** and confirm the matching broker components are running. |
| A job remains approved | Check the target and its exact `--accept` scope. A transfer waits for upload. A scheduled check waits for its next interval. A reservation waits for the matching slot to become free. |
| A command fails | Verify that the target has the required system tools and the worker can use them without elevation. The broker does not return command output. |
| The broker refuses a request | Check device enrollment and duplicate requests. The broker limits each source to eight live jobs and 30 new jobs per hour, with 40 live jobs across all machines. Stop if the owner rejected the request. |
