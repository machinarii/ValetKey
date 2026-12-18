# Communication permissions

Use one profile for one direction. An agent can ask to send a class of messages or use a named service. The owner sees the scope in **Requests** before deciding. A reply to a task does not grant permission to start a new task in the reverse direction.

**This feature requires a trusted delivery adapter.** The broker records decisions. The adapter validates the sender, applies each permission and delivers approved content. A profile by itself opens no port, grants no raw credential access and sends no messages.

## Configure one direction

Complete [machine enrollment and owner sign-in](machine-requests.md#before-enabling-requests). On the broker, create a root-owned `/etc/valetkey-broker/communications.toml` with no credentials.

```toml
[peers]
"builder/code" = "builder"
runner = "worker"
desk = "@service"

[profile.delegate]
source = "builder/code"
target = "runner"
purposes = ["work"]
replies = "brief"
max_hours = 8

[profile.report]
source = "builder/code"
target = "desk"
rights = ["notify"]
destinations = ["dashboard"]
```

The names on the left identify queues. The values on the right are enrolled machine names or `@service`, a service verified by your adapter. Every process on a machine shares its identity. Use separate machines for separate trust boundaries. Use lowercase names with digits and hyphens. Each name starts with a letter and has at most 32 characters. A queue may have two such parts separated by a slash.

On the enrolled builder, request a profile by name.

```sh
valetkey-broker access connect delegate --hours 8
```

Expect a pending ID and an owner review link. Only the owner opens the link on an approver device. For an owner-initiated request, including one from a service, open **Connections → Request communication access**, choose the direction and duration, then **Request review**. Both paths require a separate approval in **Requests**. Check the two machines, queue names, permissions and duration. The five-minute owner session is independent of the grant.

Use `valetkey-broker access status REQUEST_ID` from the sending machine. Pending requests expire in 30 minutes. Choose 1, 8 or 24 hours up to the profile limit, which defaults to one hour. The duration starts at approval. An approval replaces the active grant for that queue pair and direction. Combine rights in one profile when both are needed.

## Scope

| Field | Meaning |
| --- | --- |
| `purposes` | Select from `conversation`, `information` and `work` (delegation). Omit for service actions only. |
| `replies` | Defaults to `status`. Use `brief` for bounded responses to allowed messages. |
| `rights` | Optional `history` for approved message types, `model` for model use, `chat` with `model`, `notify` for notices and `remind` with `notify` for scheduling. |
| `destinations` | Required with `notify` only. Name up to six adapter-defined destinations. URLs, templates and logins stay with the adapter. |

Specify a purpose or a right. Configure up to 32 profiles and 64 queues. Missing enrollment hides affected profiles. A malformed file blocks communication requests. Ordinary machine jobs remain separate.

## Enforce and revoke

On the broker, give the trusted adapter read-only access to the routing metadata, machine pins, profiles and `approved-routes.d/communications/policy.json`. The approval worker is the sole writer. For a non-root reader, use a dedicated read group, root-owned inputs with mode 0640 and a root-owned setgid `communications` subdirectory with mode 2750 before the first approval. Verify each new policy inherits that group. Keep these files off agent machines. Never give the reader access to the approval socket or vault.

The adapter calls `brokerlib.communication.snapshot(Path("/etc/valetkey-broker"))` on each action. Look up `source>target` in `grants`, verify the actual caller and recipient against the pins and service identity, and enforce the exact rights, destinations, replies and purposes. Deny missing, invalid, stale or unreadable policy. Bind queued work to the grant's `generation` and `until`. Recheck before dispatch and before returning results. A missing role, changed pin, edited profile or elapsed deadline invalidates the matching snapshot. Revoke before changing bindings permanently.

For optional HTTP delivery add `--communication-socket /run/example/front.sock` to the existing broker front arguments. The front accepts POST to `/mailbox/v1/<queue>` with a body of 1–16384 bytes. It forwards to `/v1/<queue>` over the Unix socket, sets the peer IP itself and drops caller headers. Restrict socket callers to the front service, resolve the peer independently and return only a bounded JSON projection. The socket is disabled by default.

In **Requests → Active access**, choose **Revoke access → Confirm revocation**. This also cancels a pending replacement. Recent machine activity records decisions, actors and times. The broker retains 50 communication events and merges the latest 20 into the shared activity view. It stores no message bodies. Revocation cannot recall delivered messages. Test rejection, reverse direction, replacement, expiry and queued work with synthetic data before enabling delivery.
