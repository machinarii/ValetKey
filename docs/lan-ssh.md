# SSH to a LAN machine

For [agent requests](#agent-requests), configure the trusted server and destination in steps 1–3. As the owner, you can also run `valetkey ssh lab` in a private terminal on a **trusted server**. The alias selects one account, address, port, verified host key and credential route. OpenSSH opens an interactive shell. The target needs no ValetKey client.

Use a separate machine without agents. Every process on a trusted server shares its ability to fetch the routes granted to that machine. Use a dedicated non-root account on each target. Keep agents, their projects and their remote terminals off the trusted server. For an agent that only needs a health check, use [machine requests](machine-requests.md).

## 1. Prepare the trusted server

Use Python 3.9 or later and [OpenSSH 8.4](https://www.openssh.org/txt/release-8.4) or later at `/usr/bin/ssh`. The client needs HTTPS access to the broker and TCP access to the intended LAN destination. Allow only the needed ports. The destination must accept the chosen login method. Keep key-only servers key-only.

From a checkout containing the SSH helper, install the trusted-server client as the operator. Substitute your broker hostname.

```sh
./install.sh client --broker-url https://valetkey-broker.example.ts.net
valetkey role
valetkey ssh --help
```

Expect `trusted-server`. If the client was installed system-wide, save the HTTPS origin as the operator with `valetkey-broker set-url https://valetkey-broker.example.ts.net`. SSH uses the saved URL and ignores environment overrides for broker addresses.

## 2. Choose a login method

Use a dedicated credential for each destination. Add only the trusted server's name to the existing `[security].trusted_value_nodes` list in the broker's `routes.toml`. Preserve other entries and keep agent and approver machines out. The examples use `ops-server` for the trusted server. Pick one method per alias.

### SSH key

Use a dedicated OpenSSH-format private key without a passphrase. Keep your personal keys separate. Have the destination administrator authorize the **public** key for the intended non-root account. The private key stays with the owner, Vaultwarden and the trusted authentication path. Key mode requires `/usr/bin/ssh-agent` and `/usr/bin/ssh-add` on the trusted server.

For agent requests, you can skip the entry command and let the first authorized
request check the item after you configure the route and profile. For manual
setup on a trusted server, check for the multiline item and request it if absent.

```sh
valetkey-broker request ssh-lab-key --org local --kind ssh-key --purpose "SSH identity for the lab operator"
```

On a separate approver device, optionally supply the matching public key for verification. Enter the complete private key, including both boundary lines, through the broker's encrypted `/entry` page or the hidden `valetkey-entry <request-id>` prompt in an unrecorded terminal. For terminal entry, finish each copy with a period on its own line. Never paste a private key into chat, a command, an agent terminal or a configuration file.

On the broker, add this route. The `/notes` suffix selects the multiline field. Use the plain route name everywhere else.

```toml
[value.ssh-lab-key]
org = "local"
item = "ssh-lab-key/notes"
nodes = ["ops-server"]
```

For each connection the trusted server starts an isolated [OpenSSH agent](https://man.openbsd.org/ssh-agent.1) and pipes the key to [ssh-add](https://man.openbsd.org/ssh-add.1) with a 60-second identity lifetime. The client writes no private key file. It closes the temporary agent when SSH exits. The identity lifetime limits new authentication and leaves established sessions running. The destination receives a public key and a signature. Password fallback, agent forwarding and use of the operator's existing agent are disabled. Passphrase-protected keys and legacy PEM files are unsupported.

### Password

For agent requests, you can defer entry to the first authorized request.
For manual setup on a trusted server, check for the password and request it if absent.

```sh
valetkey-broker request ssh-lab --org local --if-missing --purpose "SSH login for the lab operator"
```

On a separate approver device, use the broker's encrypted `/entry` page or the hidden `valetkey-entry <request-id>` prompt in an unrecorded terminal. Store the password alone as a single line of 1–512 bytes. The destination receives the password during login.

On the broker, add this route.

```toml
[value.ssh-lab]
org = "local"
item = "ssh-lab"
nodes = ["ops-server"]
```

### Apply the chosen route

Validate and apply from the broker console.

```sh
sudo valetkey-broker routes check && sudo valetkey-broker routes install local
```

## 3. Pin the destination

On the trusted server, have an administrator create `/etc/valetkey/ssh.conf` and `/etc/valetkey/ssh_known_hosts`. Keep the directory and both files administrator-owned and read-only to the operator. The files contain public configuration only.

In `ssh.conf`, add one section per alias. Use a literal private IPv4 address in `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`. The port defaults to 22. The route names a value route in `local` or `infra`.

```ini
[lab]
address = 192.168.30.12
user = operator
port = 22
org = local
auth = key
route = ssh-lab-key
```

For a password, use `auth = password` with `route = ssh-lab`. Existing profiles without `auth` continue to use passwords. When migrating, test a separate alias and credential route first. The owner can retire the old path after verifying login. Switching authentication methods changes the destination fingerprint. Update the worker policy and request fresh approval.

At the destination's trusted console, obtain the SSH **public** host key from `/etc/ssh/ssh_host_ed25519_key.pub` or your administrator's verified inventory. In `ssh_known_hosts`, prefix the verified public key with `valetkey-` and the alias as shown below. Replace the placeholder with the public key data. The same format works for a custom port.

```text
valetkey-lab ssh-ed25519 <verified-public-key-data>
```

## 4. Connect interactively as the owner (optional)

On the trusted server, check storage and open the session. For a password, substitute `ssh-lab` in the check command.

```sh
valetkey-broker check local ssh-lab-key
valetkey ssh lab
```

An `ok` check confirms storage and route access. Only a successful SSH login confirms the target accepts the credential. Type `exit` to disconnect.

OpenSSH [checks the pinned host key](https://man.openbsd.org/ssh_config.5#StrictHostKeyChecking) for both methods. In password mode, the [askpass helper](https://man.openbsd.org/ssh.1#SSH_ASKPASS_REQUIRE) requests the password once. The helper uses a private local socket and pipes. The password stays out of command arguments, environment variables, configuration and terminal output. The command ignores SSH configuration files, disables forwarding and accepts no arbitrary remote commands or extra SSH flags.

If the host key changes, stop and verify the replacement at the target console before updating the pin. If a password prompt appears in the terminal, cancel and check the OpenSSH version. For a denied login, verify the account, route, and destination's authentication policy. To retire access, the owner removes the route and applies the broker policy again. Close existing SSH sessions separately.

## Agent requests

An agent can ask for a named command. The broker checks enrollment and policy, the owner approves one execution, and the trusted server polls for that exact command. Only the trusted server connects to the LAN machine. Agents receive the job state and a success or failure result. They receive no private key, password, shell, terminal or command output.

### Enroll the worker and destination

1. Update the broker, agent client and trusted-server client together. Complete steps 1–3 above. Only the trusted server belongs in the credential route, with exactly one verified public key line for the alias. Use a dedicated account with only the permissions the command needs.
2. Follow [machine enrollment](machine-requests.md#before-enabling-requests) for the **requesting agent**. Keep the SSH worker in `trusted_value_nodes` only. The LAN target needs no broker enrollment. If you changed machine roles, restart `valetkey-broker-entry` after applying the routes.
3. On the trusted server, run `valetkey ssh lab --fingerprint`. This reads public configuration only. It prints the alias, route and fingerprint of the account, address, port, route, authentication method and host key. Verify the destination before copying these three lines.
4. On the broker, create a root-owned `/etc/valetkey-broker/ssh-jobs.toml` with mode 0600. Use those three lines and add the worker name, its verified Tailscale StableID, permitted source machines and commands. Verify the worker ID against the broker's Tailscale inventory. Replace both placeholders below.

```toml
[lab]
route = "local/ssh-lab-key"
fingerprint = "<64 lowercase hex characters from the trusted server>"
worker = "ops-server"
stable = "<worker StableID>"
agents = ["builder"]
commands = ["health"]
```

The broker reads this file on each job request. A missing or invalid profile denies access. Changing the profile invalidates outstanding approvals when the broker next checks them. After changing the destination or host key, verify the new details and replace the fingerprint before requesting a fresh approval.

### Run the first check

On the trusted server, start a worker for one alias and one command. Omit `--watch` to poll once. With `--watch`, it polls every 30 seconds until stopped. A policy or connectivity error stops the worker.

```sh
valetkey ssh lab --work health --watch
```

On the enrolled agent, submit the request and keep its ID.

```sh
valetkey-broker access ssh lab health
```

The broker validates the agent, alias and command before it checks the exact
organization and item from the trusted server’s route. Update the broker services
and client together before relying on this flow.

- **Already stored** — the command goes to owner review. An existing item with a
  wrong or empty field still requires owner investigation. No replacement is requested.
- **Needs entry** — the broker confirms absence with a fresh sync and opens a
  password or multiline private key request. It reuses a matching pending request
  from the same machine. The agent sends the owner the printed entry link and
  the private terminal option. On the approver device, verify the item and requester
  before entering anything. The agent checks `valetkey-broker status CREDENTIAL_ID`
  and repeats the original command request once storage succeeds. Entry alone
  never schedules a command.
- **Denied (403)** — stop. Check the actual requesting machine’s enrollment,
  allowed alias and command. Respect an owner rejection. Never guess an item name
  or use another machine to retry.
- **Inventory unavailable** — no entry or job is created. Restore broker access
  to the vault before retrying.

On a paired approver device, open **Requests**. Verify the requesting agent, LAN alias, trusted server and exact executable. Choose **Approve once** or **Reject**. Pending requests expire after 30 minutes. An approval allows one claim within an hour. **Revoke access** stops future use. A command already started may finish.

On the agent, check the result with `valetkey-broker access status REQUEST_ID`. The owner can review decisions and outcomes under **Recent machine activity**. The worker discards stdout and stderr and reports success for exit code zero. A failure can also mean an SSH sign-in or transport error. Check the worker console and target before requesting another run. If the worker disconnects after claiming a job, the broker never reissues that claim. A timeout stops the SSH client and does not guarantee that remote work stopped.

### Generate an SSH key on the trusted server

For a key profile, configure the alias, worker, host key, route and agent as above.
Leave the credential absent. The enrolled agent requests a permitted command
such as `valetkey-broker access ssh lab health`.

1. On the paired approver device, open the entry link and verify the requester,
   destination and trusted server. Choose **Allow key generation** to allow one
   submission for five minutes. The import form is an alternative.
2. In a private interactive terminal on the indicated Linux trusted server,
   run the command shown in Requests, replacing the example ID below.

   ```sh
   valetkey ssh lab --generate-key REQUEST_ID
   ```

3. Authorize the printed **public** key for the non-root destination account.
   The worker never edits the destination. Ask the agent to request the command
   again and review that separate approval.

Generation requires `/usr/bin/ssh-keygen` and a tmpfs mounted at `/dev/shm`.
The helper checks the profile and authorization, generates an Ed25519 pair
in a private temporary directory there, removes the files and submits the
pair directly to the broker. Protect swap on the trusted server. The broker
checks the match and stores the private key with a one-year renewal date.
A failed submission can consume the authorization. Check status before
authorizing another attempt. A stored key is never automatically replaced.

### Separate certificate requests

For a known certificate item, use the same conditional check with multiline entry.

```sh
valetkey-broker request lab-cert --org local --kind certificate --purpose "Service certificate"
```

See [multiline credentials and pairs](credential-kinds.md#multiline-credentials-and-pairs) for chains and matching keys. The SSH worker supports passwords and dedicated
private keys only. Keep the verified host key pinned for either method.

### Choose a command

| Name | Fixed remote command | What success means |
| --- | --- | --- |
| `health` | `/usr/bin/uptime` | The account could connect and run uptime |
| `ssh-service` | `/usr/bin/systemctl is-active --quiet ssh.service` | The target's systemd SSH unit is active |
| `task-snapshot` | `/usr/local/libexec/valetkey/task-snapshot` | An owner-installed task exited with code zero |

For a custom command, use `task-` followed by a lowercase letter and up to 39 more lowercase letters, digits or hyphens. The target administrator must install that exact executable under `/usr/local/libexec/valetkey/`. Use an administrator-owned directory and executable with no write access for agents or the SSH account. Keep scripts independent of agent-writable files, configuration, inputs and working directories. Avoid general shell launchers and privilege escalation. Review the installed code before approval. The fingerprint covers the SSH destination. It cannot detect changes to a remote executable.

Add the name to `commands` on the broker and run a worker with `--work` for that name. Each request still needs approval. The worker accepts no agent-supplied arguments, input or forwarding options. Use short tasks suitable for the worker's 60-second SSH timeout.
