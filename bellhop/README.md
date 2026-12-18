# bellhop

Run tools that hold a login on a machine with no agent, and use them from the agent's machine
as if they were installed there. The agent gets the tool's results. It never gets the login.

A valet parks the car and keeps the key. A bellhop runs the errand for you.

This is not a bulletproof solution for protecting logins from agents. It is a practical way to reduce
risk in a home agentic setup: it stops a login being copied, not an allowed tool being misused.

```
agent machine                         bellhop machine (no agent)
  higgsfield upload scene.png           server.py
    -> bellhop (stand-in)   -- HTTPS -->   checks who is calling and what they ask
       sends the command                   runs the real tool with its own login
       and the file                        in an empty folder, then cleans up
    <- output, exit code, result files <-
  MCP client -> /mcp/<name>  ---------->   adds the key, forwards to the MCP server
```

## What is here

| File | Runs on | Purpose |
|---|---|---|
| `server.py` | bellhop machine | The service: runs listed tools, forwards listed MCP servers |
| `bellhop` | agent machine | The stand-in command. Link it under each tool's name |
| `bellhop.example.toml` | bellhop machine | Configuration with one tool and one local MCP server |
| `updates.py` | bellhop, as root | Hourly: proposes a newer release of a listed tool and installs the one the owner approved |
| `sweep.py` | agent machine, as root | Hourly check for logins and new tools; reports names only |
| `agent-rules.md` | agent machine | Standing instructions for the agent |
| `test_bellhop.py`, `fakes/` | anywhere | Tests against a fake tool and a fake MCP server |
| `testvm/setup.sh` | Mac or an OrbStack machine | Builds two test machines with synthetic logins |
| `install-bellhop.sh`, `proxmox-bellhop-vm.sh` | bellhop VM, Proxmox host | Installs the bellhop for real use |
| `bellhop-tools.sh`, `proxmox-bellhop-run.sh` | bellhop VM, Proxmox host | Starter tools on the bellhop; run a script or open a shell in the VM |

Python 3.11 or later, standard library only. `server.py` reuses `broker/brokerlib` from this
repository for caller identity and request handling.

## Rules the bellhop enforces

- **Callers are named.** By Tailscale machine name, the same way the broker does it. Each tool
  and MCP server lists who may use it. Everyone else gets 403.
- **Only listed subcommands run.** `allow` names the leading arguments a call must start with.
  Leave out anything that prints, exports or changes the login.
- **No paths into the bellhop.** Arguments such as `/x`, `~/x`, `-o/x`, `key=/x`, `file:/x` or `../x`
  are refused. The tool runs in an empty folder that holds only the files sent with the call.
- **Files are data.** An upload is stored under a name the bellhop picks and is never run.
- **Folders are data too.** A folder the caller writes with a slash (`dist/`, `./dist`) goes along
  as plain files and folders: no links, no devices, nothing outside it, at most 10,000 entries,
  within the upload cap. The bellhop unpacks it and runs nothing in it. Whether the **tool** runs
  or obeys what is inside is up to the command you allow: list upload commands, never ones that
  build, install or load configuration from a folder. See
  [Tools that need the project folder](../docs/project-folder-tools.md).
- **The log has names and outcomes, no values.** One line per request.

The `allow` list is the real control. The path rule is a second layer: do not list a tool or
subcommand whose purpose is to read a file you name.

## Approving a new command on the web

When the bellhop refuses a command that is not on a tool's `allow` list, the agent can ask for
it, and the owner can approve it on the broker's approval page instead of editing `bellhop.toml`
at the console. It works the way a [route approval](../docs/route-approval.md) does.

1. The agent files the proposal: the tool, the first words of the command and a reason.

   ```sh
   valetkey-bellhop --propose vercel "firewall overview" "read the firewall state for the audit"
   ```

   The bellhop checks it against its own rules first, then hands it to the broker and prints the
   approval link. Nothing is allowed by asking.
2. The owner opens the link on an approver device. The page shows the tool, the command, the
   machine that asked and the reason. The [signed-in owner](../docs/route-approval.md#owner-sign-in) picks how long
   it lasts, from one hour to "until I remove it".
3. The bellhop fetches its approved commands from the broker when a call is not on its own list,
   and keeps them for a minute. The broker cannot reach the bellhop or run anything on it.

**With the project folder.** A deploy tool that uploads the whole project and builds at the
service, such as `vercel deploy`, needs the project and the login together. The agent asks for
that as an exception, and the approval page says so and shows the risk:

```sh
valetkey-bellhop --propose --project vercel "deploy" "deploy the site to preview"
```

Once approved, that command sends the files git tracks in the current folder, plus new files git
does not ignore and the tool's link to its project (`.vercel/project.json`, `.netlify/state.json`).
`.env`, `node_modules` and anything else git ignores stay on the agent machine. The command runs
inside that copy, which is deleted afterwards. A command on the tool's `allow` list never gets the
folder: only an approval made with it does.

The risk is the one the [project folder guide](../docs/project-folder-tools.md) describes: the agent
writes that folder, so code or settings the tool runs or obeys run next to its login. Approve it
only for a command that uploads and builds elsewhere, and sign the bellhop's copy of the tool in
with a login limited to that project (a Vercel token scoped to one team, for example).

To turn it on:

- On the bellhop, set `broker = "https://valetkey-broker.<tailnet>.ts.net"` under `[bellhop]` and restart
  it. Without that line the bellhop asks nobody and only `bellhop.toml` allows anything.
- On the broker, add the bellhop's machine name to `[security] bellhop_nodes` in `routes.toml`
  and run `sudo valetkey-broker routes install`.
- In the tailnet policy, let `tag:bellhop` reach `tag:broker` on `tcp:443`.

What a web approval can never do:

- **Touch the login.** No command with one of these words can be proposed, approved or run
  through an approval: `login`, `logout`, `auth`, `env`, `token`, `tokens`, `config`, `configure`,
  `secret`, `secrets`, `credentials`, and the words a tool lists under `never`. A call that was
  allowed by an approval is refused if one of these words appears anywhere in it.
- **Loosen the other rules.** Refused options (`deny`) and the no-paths rule apply to every
  approved command.
- **Replace the list.** `bellhop.toml` is the floor and is changed only at the console. An
  approval adds one command, for the one machine that asked.
- **Name an option or a path.** A proposal is one to four plain words.

The bellhop checks every approval again each time it uses one, against the rules it has that
day. So a broker that answered wrongly could add commands of tools already listed, for callers
already listed, and nothing beyond the points above.

The owner sees and withdraws approvals at the broker console:

```sh
sudo valetkey-broker approval commands             # what is approved, for whom, until when
sudo valetkey-broker approval remove-command ID    # withdraw one; the bellhop follows within a minute
```

## Tool updates

The tools on the bellhop are installed at fixed versions and stay there. With web approvals
turned on, the bellhop can tell you when a newer release exists and install it once you approve.

1. Say where a tool's releases come from, in `bellhop.toml` at the console:

   ```toml
   [tool.vercel]
   update = "npm:vercel"        # the package it was installed from with npm install -g
   ```

2. Every hour `updates.py` (run as root by `bellhop-update.timer`) compares the installed version
   with the newest release. A release that has been out for three days (`update_wait_days`) is
   proposed to the broker. It shows on the entry page under "Waiting for your approval",
   since no agent is there to hand you a link. The proposal waits a week.
3. The approval page shows the tool, the installed and the new version, the release date and a
   link to the release. Approve during the five-minute owner session.
4. Within the hour the bellhop installs that release and reports it in its journal
   (`journalctl -u bellhop-update`).

What an approval is, and is not:

- It names one tool and one release. The package comes from `bellhop.toml`, never from the
  approval: one that names another package, a tool without an `update` line, or anything but a
  plain version number is ignored.
- It is used once. If the release does not install, the earlier version is put back and the run
  reports `FAIL`.
- It does not change the allow list. A release can add subcommands under words you already
  allow, so read the release notes and look at the list afterwards.

Put the earlier version back at the console:

```sh
sudo python3 -I /usr/local/libexec/valetkey-broker/updates.py --rollback vercel
```

Only tools installed with `npm install -g` take part. Others are updated at the console.

## Use

bellhop machine: copy `server.py` and `broker/brokerlib` to one folder, write `/etc/bellhop/bellhop.toml`
from the example, and run it as a user that owns the logins and has no other job:

```sh
python3 -I server.py --config /etc/bellhop/bellhop.toml
```

It listens on plain HTTP on loopback. For TLS on the tailnet, run ValetKey's `broker_front.py`
in front with `--backend bellhop=127.0.0.1:8460`; callers then use `https://<bellhop>/bellhop/...`.

Agent machine, one command from the repository root:

```sh
sudo ./install.sh agent --bellhop-url https://<bellhop>/bellhop --tools higgsfield   # add --broker-url for the broker
higgsfield upload scene.png                      # runs on the bellhop
higgsfield upload frames/                        # a folder goes along when written with a slash
valetkey-bellhop --list
```

It installs the stand-in and one link per tool, the sweep and its timer, and the MCP policy, all
owned by root. By hand it is `install -m 755 bellhop /usr/local/bin/bellhop`, a link per tool, and
the bellhop's address in `/etc/bellhop/url` (or `BELLHOP_URL`).

For an MCP server that runs on the bellhop, point the agent's MCP client at
`https://<bellhop>/bellhop/mcp/<name>` with no key.

## On Proxmox

The bellhop belongs on a machine no agent can reach into: a VM on the hypervisor, next to the
broker, not a container or VM under a desktop account that also runs agents.

```sh
bellhop/proxmox-bellhop-vm.sh        # on the Proxmox host as root: creates VM 212 "bellhop" and installs
bellhop/install-bellhop.sh           # what it runs inside the VM; safe to re-run there
```

The installer joins the tailnet (it prints a login link, tag `tag:bellhop`), fetches the machine's
HTTPS certificate, and starts two services: `bellhop` (user `bellhop`, loopback only) and the
broker's `valetkey-broker-front` as the only listener, on the tailnet address, port 443. Callers use
`https://valetkey-bellhop.<tailnet>.ts.net/bellhop`. It installs no tool and no login, and refuses to run on a
machine that has an agent installed.

After that, from the Proxmox host:

```sh
bellhop/proxmox-bellhop-run.sh bellhop/bellhop-tools.sh agent-dev  # install and list a starter set of tools
bellhop/proxmox-bellhop-run.sh shell                            # a shell in the VM, for the sign-ins
bellhop/proxmox-bellhop-run.sh bellhop/install-bellhop.sh          # later: update the bellhop's own code
```

`bellhop-tools.sh` installs three example command-line tools (Higgsfield, Vercel, Stripe) and lists
them with cautious allow lists. It signs nothing in; it prints the sign-in steps. Use it as a
pattern for your own tools.

`sudo valetkey-bellhop check` at the bellhop's console shows its health in one go: its services, its
tailnet name and tags, how long the certificate has left, one call to itself over HTTPS, the tools
and MCP servers it lists, the install requests waiting, and whether the broker answers if one is
set. A failed line starts with `FAIL`. Run it after an update, and after renaming the bellhop or
the broker.

The bellhop can also update its own code from its console, like the broker: `sudo valetkey-bellhop
setup <repository>` once, then `sudo valetkey-bellhop update`. It shows what would change, asks
first and puts the previous code back if the new one does not start. See
[Updating ValetKey](../docs/updating-valetkey.md#updating-the-broker-in-one-command).

With `sudo valetkey-bellhop web-update on` (off by default) that question moves to the broker's entry page: once
an hour the bellhop proposes newer code there and installs the commit you approved during your
owner session. It needs the same three things as a web-approved command: `broker` in
`bellhop.toml`, the bellhop in the broker's `bellhop_nodes`, and the tailnet grant to the broker.
[What it changes](../docs/valetkey-threat-model.md#valetkey-updates-approved-on-the-entry-page).

In the tailnet policy, add `"tag:bellhop": ["autogroup:admin"]` to `tagOwners` and one grant from
`tag:agent` to `tag:bellhop` on `tcp:443`. Nothing else should reach the bellhop. The bellhop
itself reaches the broker only if you use [web approvals](#approving-a-new-command-on-the-web).

## Adding a tool or MCP server

Step by step, for either the broker or the bellhop: [the recipe](../docs/recipe-new-tool-with-credential.md).

**An MCP server with a fixed key belongs on ValetKey's broker, not on the bellhop.** A broker `[api.*]`
route does the same forwarding, keeps the key in the vault, takes the key through the entry page
and is changed only at the broker console. The agent files `valetkey-broker request NAME-api-key`, the
owner enters the value and adds the route, and the MCP client uses
`https://<broker>/<org>/<route>/...` with no key. The bellhop's `[mcp.*]` entries remain for a
server that runs on the bellhop itself.

For command-line tools:

Installing something on the bellhop does nothing until it is listed in `bellhop.toml` and the bellhop is
restarted. The agent cannot install on the bellhop. It asks, and the owner decides:

```sh
valetkey-bellhop --request mcp buffer https://mcp.buffer.com/mcp "schedule posts"   # agent machine
python3 -I server.py --requests                                              # bellhop: what is waiting
python3 -I server.py --done <id>                                             # bellhop: handled
```

A request is a note with a name, a source and a reason. The bellhop checks the name against
[`known-tools.toml`](known-tools.toml), a list of popular tools that do not all fit ValetKey (a deploy
tool that uploads the whole project with its login, a tool better used through a broker route), and
answers the agent with how the tool fits, why and what to do instead. The agent tells the user.

For an npm tool, and only when web approvals are on, the request also goes to the broker's page, and
the agent gets its link. A known tool is installed from its known package, whatever source the agent
named. Once the owner approves there, the bellhop's hourly update timer installs the newest release
with npm. It stays unusable until the owner signs it in and adds its `[tool.NAME]` entry at the
console. Any other source waits for the owner, as before.

## Keeping the agent machine clean

Three things on the agent machine, all owned by root so the agent's user cannot change them.
`sudo ./install.sh agent` sets up all three:

- **Policy.** `/etc/claude-code/managed-settings.json` with `allowManagedMcpServersOnly` and an
  `allowedMcpServers` entry for the broker and for `https://<bellhop>/bellhop/mcp/*`. Claude Code then
  refuses any MCP server elsewhere. Local MCP servers that need no key must be listed there by name.
- **Instructions.** The same file's `claudeMd` holds `agent-rules.md`: tools that need a login
  are requested from the bellhop, not installed locally.
- **Sweep.** `sweep.py` on an hourly timer. It reports login files, key files, `.env` files and
  MCP settings that hold a key, MCP servers that bypass the bellhop, and programs that appeared in
  the user's tool folders since the known list. It prints paths and reasons, never contents.
  Expected items go in `/etc/bellhop/sweep-allow`; `sweep.py --accept` takes the current tools as
  known.

The policy covers Claude Code only. Codex reads its own settings; the sweep still reports MCP
servers in `~/.codex/config.toml`.

## Test

```sh
python3 -m unittest bellhop/test_bellhop.py     # 17 tests, fake fixtures only
bellhop/testvm/setup.sh                         # two OrbStack machines, then an end-to-end check
bellhop/testvm/drill.sh                         # rehearses install-bellhop.sh with a fake tailscale, over HTTPS
bellhop/testvm/setup.sh delete
```

## Limits

- **The agent can still use every listed tool.** This stops a login being copied. It does not
  limit what is done with it. Keep keys narrow and capped.
- **Native OAuth sign-in for MCP.** Connect an approved client directly to the provider’s MCP
  endpoint and keep its tokens off agent machines. Skip the bellhop and broker routes.
- **MCP servers must speak HTTP.** One that only talks over standard input needs a bridge on the
  bellhop's loopback first.
- **Output arrives when the tool exits.** No live progress for long jobs.
- **Uploads are capped** at `max_upload_mb` (50 by default, which is also `broker_front`'s cap).
- **Result files come back from the top of the job folder only**, not from subfolders.
- **The whole project folder is sent only for a command approved with it.** See
  [Tools that need the project folder](../docs/project-folder-tools.md).
- **The sweep detects; it does not prevent.** It looks six folders deep, skips dependency
  folders, and knows a fixed list of login locations. A login hidden elsewhere is missed.
- **Installs are not blocked.** An agent can still install a program into its home folder. It
  cannot create a login for it, and the sweep reports the new program.
- **A tool that runs project code with a key cannot be made safe this way.** Tests and dev
  servers run code the agent wrote, and that code can print the key wherever it runs.
- **A web approval is as wide as its words.** Approving `project` allows every command that
  starts with `project`. Approve the longest prefix that does the job, and prefer a time limit.
- **An approved update installs with root's rights**, as the console install did. The approval
  bounds which package and which release; it does not vouch for what the release contains. The
  waiting period gives a bad release time to be withdrawn, no more.
- **Rollback reinstalls the earlier version from the registry.** No copy is kept on the bellhop.
- **If the broker cannot be reached, approved commands stop** until it answers again. Commands
  in `bellhop.toml` keep working.
- **`identity = "address"` trusts the source address.** It is for test networks without
  Tailscale. Do not use it on a network you share.
