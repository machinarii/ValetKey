<p align="center">
  <img src="docs/images/valetkey-banner.png" width="100%" alt="ValetKey: a sealed stone keep on a still lake at sunrise, its one doorway glowing amber, a figure waiting outside. The key never leaves the keep.">
</p>

<p align="center"><b>Your agents use the key, but they never see it.</b></p>

<p align="center">
  <b>A self-hosted, isolated credential broker for AI agents.</b><br>
  Give an AI agent access to CLI, MCP and API while the credentials stay on a separate machine:<br>
  a credential broker and a tool runner on their own machines, joined over your private Tailscale network.
</p>

<p align="center">
  <img alt="Python: standard library only" src="https://img.shields.io/badge/python-standard%20library%20only-3776ab?style=flat-square&logo=python&logoColor=white">
  <img alt="Self-hosted with Proxmox, Tailscale and Vaultwarden" src="https://img.shields.io/badge/self--hosted-Proxmox%20%C2%B7%20Tailscale%20%C2%B7%20Vaultwarden-1d4e6e?style=flat-square">
  <img alt="Clients: Linux and macOS" src="https://img.shields.io/badge/clients-Linux%20%C2%B7%20macOS-2d81ff?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-3a3a3a?style=flat-square">
  <img alt="Status: 0.9.1, for personal use" src="https://img.shields.io/badge/status-0.9.1%20%C2%B7%20for%20personal%20use-d69e2e?style=flat-square">
</p>

<p align="center">
  <a href="#what-is-valetkey">What it is</a> ·
  <a href="#key-highlights">Key highlights</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#prerequisites">Prerequisites</a> ·
  <a href="#updating-valetkey">Updating</a> ·
  <a href="#guides">Guides</a> ·
  <a href="#status">Status</a> ·
  <a href="#license-and-credits">License</a>
</p>

<br>

<p align="center">
  <img src="docs/images/how-it-works.svg" width="860" alt="Animated diagram with a legend: a green dot is a request, a yellow dot is a master key (the real credential), a blue dot is a credential a tool keeps for itself. An agent machine that holds no keys or credentials sends the broker a request with no key in it. The broker checks the calling machine and takes that route's master key from the vault; fnox adds the key and forwards the request to a service API or CLI. The answer comes back to the agent without the key. For a tool with its own credential, the agent calls the bellhop, which runs the MCP server or tool with that credential and returns only the output. The vault, the broker and the bellhop sit in an area marked: no agent runs here.">
</p>

<br>

## What is ValetKey

ValetKey is a **credential broker for AI agents**, a kind of agent security infrastructure that
isolates keys from agents. It works with the agent harness you already use, such as Claude Code,
Codex and/or T3 Code, and does not replace it.

| Part | Role | What it does |
|---|---|---|
| broker | Credential-injecting proxy, "secretless" access | Agents call a service through it with no key; it checks the calling machine and adds the key on the way out. It also serves the key entry page and route approvals. On agent machines, the `valetkey-broker` command calls it, requests keys and reports their status. |
| fnox | Secret injector | Runs inside the broker and puts the key into each outgoing request. |
| vault | Secrets manager (Vaultwarden) | Keeps every key, encrypted, on its own machine. Agents never reach it; the broker reads from it. |
| bellhop | Remote tool runner | Runs command-line tools and MCP servers that keep their own login, on a separate machine. |
| trusted server (optional) | Application host | Runs an application that must hold a key itself, such as a web app that reads its database password. It fetches only that key from the broker, and no agent runs on it. |
| MCP routes | MCP gateway | broker routes to MCP servers that need a fixed key: agents connect with no key, and you see which tools the key opens. |
| Rules, policy & sweep | Agent guardrails | Teach agents the workflow, limit MCP servers and report logins that appear on agent machines. |

## Key highlights

<table>
  <tr>
    <td width="25%" valign="top">
      <p><b>🔑 No keys on agent machines</b></p>
      An agent calls a broker route with no key. The broker checks the calling machine, method and path, adds the key from Vaultwarden and forwards the request.
    </td>
    <td width="25%" valign="top">
      <p><b>🛎️ A bellhop for tools that sign in</b></p>
      Command-line tools that keep their own login run on a separate bellhop machine. Agents use them by name and get the output, never the login.
    </td>
    <td width="25%" valign="top">
      <p><b>🧱 Containment first</b></p>
      Every part has its own machine and one installer. Agents run apart from the broker, vault, bellhop and the devices where you enter keys.
    </td>
    <td width="25%" valign="top">
      <p><b>🙋 You stay in charge</b></p>
      Agents ask for keys and routes by name. Sign in on your approver device to enter a key, review requests or revoke access.
    </td>
  </tr>
</table>

## How it works

1. **APIs:** the agent calls a route on the broker. The broker checks the calling machine, HTTP
   method and path, then adds the key from Vaultwarden and forwards the request.
2. **Tools with their own login:** the bellhop runs approved commands and returns their
   results.
3. **New keys:** an agent requests the item by name, and you enter the key on your **approver
   device**, where you can also approve requested routes. Recommended: your phone, the computer
   you work from, or both. The computer you work from is the one where you give agents their
   instructions, for example in T3 Code connected to the agent machines. The agents themselves run
   elsewhere: keep them off this device. Use the broker's entry page in your browser or a hidden
   prompt in your terminal.
4. **Models:** Claude Code and Codex can use their subscriptions or API credits. For API billing,
   ValetKey keeps the Anthropic, OpenAI or OpenRouter key on the broker. Memory capture with
   **claude-mem is optional**.
5. **Updates:** a new version of ValetKey, Vaultwarden or a bellhop tool can wait on the same entry
   page for your approval. The machine installs exactly the version you approved, keeps a copy of
   what it replaces and puts it back if the new one does not come up. An agent can tell you that one
   waits and hand you the link; only you can approve it. This is off until you turn it on.

**Claude's own model login is a deliberate exception.** For unattended subscription use, the owner
can grant one VM its own Claude setup-token. Any process on that VM can copy it, and removing the
grant cannot recall a copy. Native Claude web login is also available. For subscriptions, Codex uses
its own ChatGPT sign-in and has no corresponding ValetKey grant.
[Why the subscription terms shaped this choice](docs/security-boundaries.md#should-an-agent-machine-hold-its-own-model-credential)

## Screenshots

This earlier phone walkthrough uses an example service. The current web UI starts with password and authenticator verification.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/phone-flow-dark.gif">
    <img src="docs/images/phone-flow-light.gif" width="320" alt="A phone walks through six steps in a loop. One: on the entry page, the request trackboard-api-key, requested by the machine devbox, gets its value pasted in and Store secret is pressed. Two: the Key stored page says the key is in the vault and that no route uses it yet. Three: the route approval page shows the machine devbox, the key local/trackboard-api-key and the address the call goes to, then the route, method, path and a limit to read-only tools; access is set to last 7 days and a six-digit authenticator code is typed. Four: a tick is drawn and the page says access is approved, for 7 days. Five: the page Approve a ValetKey update shows the machine valetkey-bellhop, the installed commit and the one it would become, the repository with a link to the changes, three commit titles and a note that the new code runs as root there; a six-digit authenticator code is typed. Six: a tick is drawn and the page says the update is approved and the bellhop installs it within the hour.">
  </picture>
</p>

## Quick start

Use a private Tailscale network. Run agents on dedicated machines. Keep them separate from the
broker, vault, bellhop, any machine where you enter keys or a service reads them, and the host that
administers those machines. An optional **trusted server** runs an application that needs a key
directly, such as a web app that reads its database password. Skip this role if all your tools use
brokered API routes. [Secure setup](docs/secure-setup.md)

Install in this order; each step needs the one before it:

1. **The servers:** the vault, then the broker, then the bellhop. Option 1 does all three on
   Proxmox; option 2 installs them one by one.
2. **The approver machine** (a phone needs nothing installed), then pair your authenticator app
   with the broker. At the broker's console, run `sudo valetkey-broker approval pair <approver machine>`
   and complete pairing. After pairing your first device, set the shared owner password
   once at the broker console with `sudo valetkey-broker approval password`. [Sign in](docs/route-approval.md#owner-sign-in)
   with the password and that device’s code. The session expires after 10 minutes of inactivity by default.
3. **The agent machines.** Setup asks for the broker's address,
   `https://valetkey-broker.<tailnet>.ts.net`.

Then follow [Getting started](docs/installation.md#then-set-it-up): the vault accounts, the
broker's login, and your first key and route.

### Option 1: Install ValetKey on Proxmox

Recommended for the servers. As root on the Proxmox VE host, one command creates the **vault**, the
**broker** and the **bellhop** as separate guests and installs each one:

```sh
curl -fsSL https://github.com/machinarii/ValetKey/archive/refs/heads/main.tar.gz | tar xz
cd ValetKey-main && bash install.sh proxmox
```

To choose the guest IDs, see
[the installation guide](docs/installation.md#fresh-installation-on-proxmox-ve). The agent machine
and the approver machine are not created by this command: install them as in option 2.

### Option 2: Install ValetKey on each machine

Open the setup that matches your machines. If you used option 1, skip the three servers.

<details>
<summary><b>Setup A: macOS for the approver and agent machines, Linux for the servers</b></summary>

**On each Mac** (Homebrew), add ValetKey's packages:

```sh
brew tap machinarii/valetkey https://github.com/machinarii/ValetKey
brew trust machinarii/valetkey
```

Then, on the **agent machine** (where AI agents run):

```sh
brew install valetkey-agent
valetkey-broker set-url https://valetkey-broker.<tailnet>.ts.net
valetkey-agent-setup
```

On the **approver machine** (the computer you work from, with no agents running on it, where you enter keys):

```sh
brew install valetkey-approver
valetkey-broker set-url https://valetkey-broker.<tailnet>.ts.net
```

**The Linux servers**: the **vault**, the **broker** and the **bellhop**. On three Linux machines
of your own (apt, on Debian or Ubuntu), add the repository and install the package on each:

```sh
curl -fsSL https://machinarii.github.io/ValetKey/apt/valetkey.gpg | sudo tee /usr/share/keyrings/valetkey.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/valetkey.gpg] https://machinarii.github.io/ValetKey/apt ./" \
  | sudo tee /etc/apt/sources.list.d/valetkey.list
sudo apt-get update && sudo apt-get install valetkey
```

Then set the machine up. The command asks which machine this is:

```sh
valetkey-setup
```

</details>

<details>
<summary><b>Setup B: macOS for the approver machine, Linux for the agent machine and servers</b></summary>

**On the Mac** (Homebrew), the **approver machine**:

```sh
brew tap machinarii/valetkey https://github.com/machinarii/ValetKey
brew trust machinarii/valetkey
brew install valetkey-approver
valetkey-broker set-url https://valetkey-broker.<tailnet>.ts.net
```

**The Linux machines**: the **agent machine** and the three servers. Install them as in setup C
below.

</details>

<details>
<summary><b>Setup C: Linux for every machine/server</b></summary>

**On each machine** (apt, on Debian or Ubuntu): the **agent machine**, the **approver machine**
and the three servers. One signed package covers them all. Add the repository and install the
package:

```sh
curl -fsSL https://machinarii.github.io/ValetKey/apt/valetkey.gpg | sudo tee /usr/share/keyrings/valetkey.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/valetkey.gpg] https://machinarii.github.io/ValetKey/apt ./" \
  | sudo tee /etc/apt/sources.list.d/valetkey.list
sudo apt-get update && sudo apt-get install valetkey
```

Then set the machine up. The command asks which machine this is and, on an agent or approver
machine, the broker's address:

```sh
valetkey-setup
```

</details>

In any setup, an optional trusted server is one more Linux machine, installed the same way.

On another Linux distribution, run the installer script; see
[the installation guide](docs/installation.md#other-ways-to-install).

## Prerequisites

**Hardware: a machine where no agent runs.** The vault and the broker hold your keys, so they
must sit on hardware your agents cannot log in to or administer. A mini PC such as an Intel NUC, a
Raspberry Pi, a spare laptop or a home server will do. A second user account or a container on the
machine where agents run does not count: everything on that machine shares its network identity.

The vault, the broker and the bellhop each need a system of their own. Either:

- **one machine with a hypervisor** that runs them as separate guests. Proxmox VE is the tested
  path, and one command creates all three; or
- **one small machine for each**, for example three Raspberry Pis for the vault, the broker and the bellhop.

The broker wants 2 CPU cores, 2 GB of memory, 8 GB of disk and a TPM or virtual TPM, which
protects the vault login it keeps on disk. Most mini PCs have a TPM and a Proxmox VM gets a virtual
one. A Raspberry Pi has none, so there the login is protected only by a key on the same disk; the
Pi (arm64) is also not a tested path yet.

**Software and accounts:**

| Where | Needs |
|---|---|
| **vault** | Linux with Docker. The installer runs [Vaultwarden](https://github.com/dani-garcia/vaultwarden) 1.37.2 or later and publishes it on the tailnet only. |
| **broker** | Debian 12+ or Ubuntu 24.04+ with systemd 250+ and Python 3.11+. The installer adds the Bitwarden CLI, [fnox](https://fnox.jdx.dev), `jq`, `git`, `gpg` and `qrencode`. |
| **bellhop** | Debian 12+ or Ubuntu 24.04+ with systemd and Python 3.11+, plus the MCPs/tools you want it to run. |
| **agent machine** | macOS or Linux with Python 3.9+ and your agent, such as Claude Code or Codex. On macOS, [Homebrew](https://brew.sh) to install ValetKey. |
| **approver machine** | Recommended: your phone, the computer you work from, or both. You may direct agents from it (for example in T3 Code connected to the agent machines), but no agent runs on it. Needs a browser and an authenticator app (TOTP) for approving routes. For the terminal prompt instead of the browser: macOS or Linux with Python 3.9+. |
| **trusted server** (optional) | Linux with Python 3.9+ and [fnox](https://fnox.jdx.dev), for an application that must hold a key itself. No agent runs on it. |

Every machine/server needs to be on [Tailscale](https://tailscale.com), on one tailnet with MagicDNS and
HTTPS certificates turned on. You need admin access to edit its access rules.

Sizes and details for each role are in the
[installation guide](docs/installation.md#requirements).

<a id="upgrading"></a>

## Updating ValetKey

**ValetKey 0.9.1** queues [vault item name cleanup](docs/item-name-cleanup.md) once per broker installation. Review the exclusions and opt-out before installing if other tools depend on exact spellings.

**Moving to 0.9.0?** [Update the broker first](docs/updating-valetkey.md#moving-to-090).
Keep your current pairings and owner password. Home shows pending approvals and reported
issues. [Settings](docs/owner-settings.md) lets you manage sign-in, devices and time zones.
[LAN SSH commands](docs/lan-ssh.md#agent-requests) require a separate trusted server and owner approval.

One line per machine, run on that machine:

| Machine | Update |
|---|---|
| broker, bellhop | `sudo valetkey update`: shows the commits and asks before it installs them (`--dry-run` only shows them) |
| vault | `sudo valetkey-vault update` for Vaultwarden: asks first and keeps a copy of the data. ValetKey's own commands: `sudo ./install.sh update` in a checkout |
| agent machine, approver device or trusted server, using apt | `sudo apt-get update && sudo apt-get upgrade && sudo valetkey-setup update`. Without `apt-get update` first, apt does not see the new version |
| agent machine, approver device or trusted server, using checkout | `git pull && sudo ./install.sh update` |
| macOS agent | `brew update && brew upgrade machinarii/valetkey/valetkey-agent && valetkey-agent-setup --refresh-rules` |
| macOS approver or trusted server | Run `brew update`, then `brew upgrade valetkey-approver` or `brew upgrade valetkey-trusted-server` for the installed role. |

On an agent machine the update also brings ValetKey's rules up to date where Claude Code's policy,
`CLAUDE.md` or Codex's `AGENTS.md` has them, and leaves the rest of those files alone. Lines of your
own for one machine go in `/etc/valetkey/rules.local.md`; every update keeps them after ValetKey's rules.

`valetkey update` on any machine prints the line for that machine and the latest public release
(`valetkey version` shows the installed one). Updates can also wait on the broker's entry page for your
approval: Vaultwarden with `valetkey-vault approval`, ValetKey itself on the broker, bellhop and vault
with `web-update on` (both off by default). On an agent machine, `valetkey-broker updates` lists what
waits with its approval link, so an agent can hand it to you. `sudo valetkey-broker check` and
`sudo valetkey-bellhop check` show each machine's health afterwards.
New installations name their machines `valetkey-broker`, `valetkey-vault` and `valetkey-bellhop`; an existing
installation keeps its names.
[Update by role](docs/updating-valetkey.md) · [Approve updates on the entry page](docs/updating-valetkey.md#approving-valetkey-updates-on-the-brokers-page) · [Machine names](docs/updating-valetkey.md#machine-names)

## Guides

| I want to… | Read |
|---|---|
| Set the time zone, timeout, password or second factor | [Owner settings](docs/owner-settings.md) |
| Sign in or pair another device | [Owner sign-in](docs/route-approval.md#owner-sign-in) |
| Request a health check, diagnostic, transfer or reservation | [Machine requests](docs/machine-requests.md) |
| Approve messages, notifications or task delegation | [Communication permissions](docs/communication-permissions.md) |
| Use native Claude Remote Control | [Claude sign-in and launch controls](docs/native-oauth.md) |
| Work with GitHub pull requests and CI | [GitHub App and valetkey-gh](docs/github-app.md) |
| Limit agent sessions or use Infisical | [Isolated sessions and access history](docs/workload-access.md) |
| Understand the broker, bellhop and network layout | [System design and containment](docs/system-design.md) |
| Add a credential, update a route or diagnose a failure | [Operations and command reference](docs/operations.md) · [Troubleshooting](docs/operations.md#troubleshooting) |
| Approve an API route with an authenticator, limit it in time or to some tools | [Route approval](docs/route-approval.md) |
| Approve updates of ValetKey, Vaultwarden or a bellhop tool from your phone | [ValetKey's own](docs/updating-valetkey.md#approving-valetkey-updates-on-the-brokers-page) · [Vaultwarden](docs/updating-valetkey.md#approving-a-vaultwarden-update-on-the-brokers-page) · [Bellhop tools](bellhop/README.md#tool-updates) |
| Approve individual LAN SSH commands through a trusted server | [SSH keys, passwords and host verification](docs/lan-ssh.md) |
| See which MCP servers, APIs and command-line tools work | [What works with ValetKey](docs/what-works.md) |
| See how each kind of key or sign-in is set up | [Credential kinds](docs/credential-kinds.md) |
| Use a tool that needs the whole project folder | [Tools that need the project folder](docs/project-folder-tools.md) |
| Use a service you sign in to (OAuth) | [Services you sign in to](docs/oauth-sign-in.md) |
| Use an AWS service or the AWS MCP Server | [AWS services (SigV4)](docs/aws-sigv4.md) |
| Use Google Gemini or Amazon Nova models | [Gemini and Nova models](docs/gemini-and-nova.md) |
| Use API credits with Claude Code or Codex | [Model API accounts and OpenRouter](docs/model-api-accounts.md) |
| Configure Claude Code, Codex or optional claude-mem capture | [Agent setup](docs/agent-setup.md) · Run `valetkey-broker guide claude-mem` for offline guidance |
| Run your agents from T3 Code | [T3 Code](docs/t3-code.md) · [GitHub without a local login](docs/t3-code.md#native-github-pr-and-ci-controls) |
| Add a tool, MCP server or Git remote | [New tool recipe](docs/recipe-new-tool-with-credential.md) · [Git through the broker](docs/git-through-the-broker.md) · [Several keys for one service](docs/several-keys-per-service.md) |
| Review the threat model or report a security issue | [Security model](docs/security-boundaries.md#security-model) · [Security policy](SECURITY.md) |
| See measured overhead or run the test suite | [Token and latency measurements](docs/performance.md) · [Development](docs/development.md) |

## Status

> [!WARNING]
> **For personal use on a private tailnet, at your own risk; not for enterprise use.** Never expose
> the broker, bellhop or vault to the internet. ValetKey is a practical way to reduce the risk of
> agents reading your keys on your own machines, not a bulletproof one: it does not stop an agent
> misusing an operation you approved, and it has had no independent security audit. If you have
> compliance requirements, many users or keys whose loss you could not absorb, use it as a starting
> point and not as your only control. [Security limits](docs/security-boundaries.md)

Report vulnerabilities privately through GitHub's *Report a vulnerability*; see the
[security policy](SECURITY.md).

---

## License and credits

ValetKey is released under the [MIT license](LICENSE). Copyright (c) 2026 Jinsoo An (machinarii).
The license requires that the copyright notice, with that name, stays in every copy or substantial
portion of the code. If you use ValetKey or build on it, please also credit "Jinsoo An" with a link
to https://github.com/machinarii/valetkey; see [NOTICE](NOTICE).
