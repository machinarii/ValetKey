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
  <img alt="Status: 0.6.0, for personal use" src="https://img.shields.io/badge/status-0.6.0%20%C2%B7%20for%20personal%20use-d69e2e?style=flat-square">
</p>

<p align="center">
  <a href="#what-is-valetkey">What it is</a> ·
  <a href="#key-highlights">Key highlights</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#prerequisites">Prerequisites</a> ·
  <a href="#updating-procedure">Updating</a> ·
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
      Agents ask for keys and routes by name. You type the value, or approve a route with an authenticator code, on your own approver machine.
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

**Claude's own model login is a deliberate exception.** For unattended subscription use, the owner
can grant one VM its own Claude setup-token. Any process on that VM can copy it, and removing the
grant cannot recall a copy. Native Claude web login is also available. For subscriptions, Codex uses
its own ChatGPT sign-in and has no corresponding ValetKey grant.
[Why the subscription terms shaped this choice](docs/security-boundaries.md#should-an-agent-machine-hold-its-own-model-credential)

## What works with ValetKey

Services and tools ask for their key in different ways. This is what ValetKey handles, and what
it leaves out on purpose. In every row that works, the agent machine holds no key.
[Credential kinds](docs/credential-kinds.md) has the commands for each.

**Remote MCP servers and HTTP APIs** (through the broker)

| The service asks for | Works | How |
|---|---|---|
| A fixed key in the `Authorization` header (Bearer, or any other form) | Yes | A route; `--auth bearer` is the default |
| A user name and a password (HTTP Basic) | Yes | `--encode basic` for a key alone, `--encode basic-pair` for `name:password` |
| A key in a header of its own (`X-API-Key`, `xi-api-key`) | Yes | `--header NAME` |
| Two keys in two headers | Yes | `--also HEADER=ITEM` |
| A key in the address (`?key=…`, or part of the path) | Yes | `--query NAME`; a key in the path is the owner's to write (`prefix`) |
| A sign-in in your browser (OAuth), the service registers clients itself: most remote MCP servers | Yes | `--oauth ADDRESS`, then you sign in on the entry page |
| A sign-in with an app you registered at the service, or a client metadata document | Yes | The same, and you enter the app's client ID on the entry page |
| A client ID and a client secret, no person signs in (OAuth client credentials) | Yes | `--auth client-credentials:TOKEN_URL` |
| A Google service account key file | Yes | `--auth google:SCOPE` |
| A GitHub App's private key | Yes | `--auth github-app:APP/INSTALLATION` |
| AWS, including the AWS MCP Server (requests signed as an IAM role) | Yes | `--auth sigv4:REGION/SERVICE@ROLE_ARN`: [AWS services](docs/aws-sigv4.md) |
| S3-compatible storage outside AWS (R2, B2, MinIO) | Yes | `--auth sigv4-key:REGION/SERVICE` |
| A service on your own network: another port, its own certificate | Yes | The owner writes the route (`ca`, port) |
| Git over HTTPS | Yes | [Git through the broker](docs/git-through-the-broker.md) |
| Model APIs for Claude Code and Codex (Anthropic, OpenAI, OpenRouter) | Yes | [Model API accounts](docs/model-api-accounts.md) |
| A WebSocket or another connection that stays open both ways (realtime voice, market streams) | No | The broker forwards one request and its reply, streamed replies included |
| A signature of its own on each request (exchange HMAC schemes, OAuth 1.0a, keys that must be elliptic-curve) | No | Only AWS's signature is built in |
| A secret inside the request body, or a client certificate (mTLS) | No | Run the caller on a trusted server |
| A sign-in the service describes at no `/.well-known/` address | No | If it comes as a command-line tool, use the bellhop |

**Command-line tools**

| The tool | Works | How |
|---|---|---|
| Keeps its own login or key file, and needs only the files or folders you name | Yes | The [bellhop](bellhop/README.md) runs it; `dist/` goes along as data |
| Lets you set the address of its API (git, AWS CLI, most SDKs) | Yes | It runs on the agent machine, pointed at a broker route |
| Must run in the whole project folder with its login beside it (deploy tools that build, infrastructure tools, image pushes) | No | [Three ways around it](docs/project-folder-tools.md): point it at the broker, send only the built folder, or push with git and let the service build |
| Speaks no HTTP: a database, SSH or mail password | Not from an agent machine | A [trusted server](docs/secure-setup.md) holds the key and offers a narrow service |

**MCP servers that run as a local program**

| The server | Works | How |
|---|---|---|
| Needs no key | Yes | Installed on the agent machine as usual, after the security check in the rules |
| Needs a key in its environment | No, not on an agent machine | Use the service's remote MCP server through a broker route, or run the server on the bellhop |
| Needs a key and the project folder together | No | The agent already reads the folder with its own tools; give it the service through a broker route |

The same table is in the rules that Claude Code, Codex and T3 Code sessions read, so an agent
picks the row before it asks you for anything.

## Screenshots

The pages you use on your approver machine, shown on a phone. The service in them is made up.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/phone-flow-dark.gif">
    <img src="docs/images/phone-flow-light.gif" width="320" alt="A phone walks through four steps in a loop. One: on the entry page, the request trackboard-api-key, asked by the machine devbox, gets its value pasted in and Store secret is pressed. Two: the Key stored page says the key is in the vault and that no route uses it yet. Three: the route approval page shows the machine devbox, the key local/trackboard-api-key and the address the call goes to, then the route, method, path and a limit to read-only tools; access is set to last 7 days and a six-digit authenticator code is typed. Four: the page says the route is active for 7 days.">
  </picture>
</p>

## Quick start

Use a private Tailscale network. Run agents on dedicated machines. Keep them separate from the
broker, vault, bellhop, any machine where you enter keys or a service reads them, and the host that
administers those machines. An optional **trusted server** runs an application that needs a key
directly, such as a web app that reads its database password. Skip this role if all your tools use
brokered API routes. [Secure setup](docs/secure-setup.md)

1. **Install ValetKey on each machine.** Open the setup that matches your machines.

   <details>
   <summary><b>Setup A: macOS for the approver and agent machines, Linux for the servers</b></summary>

   **On each Mac** (Homebrew), add ValetKey's packages:

   ```sh
   brew tap machinarii/valetkey https://github.com/machinarii/valetkey
   brew trust machinarii/valetkey
   ```

   Then, on the **agent machine** (where AI agents run):

   ```sh
   brew install valetkey-agent
   valetkey-broker set-url https://broker.<tailnet>.ts.net
   valetkey-agent-setup
   ```

   On the **approver machine** (the computer you work from, with no agents running on it, where you enter keys):

   ```sh
   brew install valetkey-approver
   valetkey-broker set-url https://broker.<tailnet>.ts.net
   ```

   **The Linux servers**: the **vault**, the **broker** and the **bellhop**.

   Recommended: **Proxmox VE**. As root on the Proxmox host, one command creates the three as
   separate guests and installs each one:

   ```sh
   curl -fsSL https://github.com/machinarii/valetkey/archive/refs/heads/main.tar.gz | tar xz
   cd valetkey-main && bash install.sh proxmox
   ```

   Or, on three Linux machines of your own (apt, on Debian or Ubuntu), add the repository and
   install the package on each:

   ```sh
   curl -fsSL https://machinarii.github.io/valetkey/apt/valetkey.gpg | sudo tee /usr/share/keyrings/valetkey.gpg >/dev/null
   echo "deb [signed-by=/usr/share/keyrings/valetkey.gpg] https://machinarii.github.io/valetkey/apt ./" \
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
   brew tap machinarii/valetkey https://github.com/machinarii/valetkey
   brew trust machinarii/valetkey
   brew install valetkey-approver
   valetkey-broker set-url https://broker.<tailnet>.ts.net
   ```

   **The Linux machines**: the **agent machine** and the three servers. Install them as in setup C
   below.

   </details>

   <details>
   <summary><b>Setup C: Linux for every machine/server</b></summary>

   **The Linux servers**: the **vault**, the **broker** and the **bellhop**. Recommended:
   **Proxmox VE**, with the one command shown in setup A. Otherwise install them with apt, like the
   other machines below.

   **On each machine** (apt, on Debian or Ubuntu): the **agent machine**, the **approver machine**
   and, without Proxmox, the three servers. One signed package covers them all. Add the repository
   and install the package:

   ```sh
   curl -fsSL https://machinarii.github.io/valetkey/apt/valetkey.gpg | sudo tee /usr/share/keyrings/valetkey.gpg >/dev/null
   echo "deb [signed-by=/usr/share/keyrings/valetkey.gpg] https://machinarii.github.io/valetkey/apt ./" \
     | sudo tee /etc/apt/sources.list.d/valetkey.list
   sudo apt-get update && sudo apt-get install valetkey
   ```

   Then set the machine up. The command asks which machine this is:

   ```sh
   valetkey-setup
   ```

   </details>

   In any setup, an optional trusted server is one more Linux machine, installed the same way.

   On another Linux distribution, run the installer script; see
   [the installation guide](docs/installation.md#other-ways-to-install), which also covers choosing
   the Proxmox guest IDs.

2. Follow the guide to sign the broker in, authorize your first route and verify it with a test
   credential. [Installation and first setup](docs/installation.md)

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

## Updating procedure

`valetkey` is the same command as `valetkey-broker` on every machine, and `valetkey --help` lists what it does.
Run `valetkey version` for the installed CLI version and `valetkey update` to update the machine you are on:
it finds the machine's role (`valetkey role`). On the broker and the bellhop, `sudo valetkey update` shows the
commits and asks before it installs them (`--dry-run` only shows them). On other machines it says how that
machine is updated and prints the latest public release.
The broker, vault, bellhop and clients have different update procedures.
[Update by role](docs/updating-valetkey.md)

## Guides

| I want to… | Read |
|---|---|
| Understand the broker, bellhop and network layout | [System design and containment](docs/system-design.md) |
| Add a credential, update a route or diagnose a failure | [Operations and command reference](docs/operations.md) · [Troubleshooting](docs/operations.md#troubleshooting) |
| Approve an API route with an authenticator, limit it in time or to some tools | [Route approval](docs/route-approval.md) |
| See how each kind of key or sign-in is set up | [Credential kinds](docs/credential-kinds.md) |
| Use a tool that needs the whole project folder | [Tools that need the project folder](docs/project-folder-tools.md) |
| Use a service you sign in to (OAuth) | [Services you sign in to](docs/oauth-sign-in.md) |
| Use an AWS service or the AWS MCP Server | [AWS services (SigV4)](docs/aws-sigv4.md) |
| Use API credits with Claude Code or Codex | [Model API accounts and OpenRouter](docs/model-api-accounts.md) |
| Configure Claude Code, Codex or optional claude-mem capture | [Agent setup](docs/agent-setup.md) · Run `valetkey-broker guide claude-mem` for offline guidance |
| Run your agents from T3 Code | [T3 Code](docs/t3-code.md) |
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
