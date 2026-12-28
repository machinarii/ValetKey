# Updating ValetKey

Both version commands use Python 3.9+ and its standard library. `valetkey-broker version` works offline. `valetkey-broker update` (available since 0.2.1) checks public GitHub tags anonymously and prints the newest stable version. It needs DNS, direct outbound HTTPS to `api.github.com` on TCP 443 and a working TLS trust store. It bypasses environment proxy settings. The check runs independently of Git, the broker and the vault. On the broker with `sudo`, `valetkey-broker update` goes further and installs the broker's own update; it shows what changes and asks first.

## Moving to 0.9.1

Before installing the broker, review [vault item name cleanup](item-name-cleanup.md).
The entry service can rename eligible login items in place. If an external tool depends
on exact spellings, set `enabled = false` at the top of
`/etc/valetkey-broker/name-cleanup.toml` before updating. Rolling back the software
does not undo vault edits.

Update the broker first, then the trusted server and clients. Direct approval links
retain their destination through sign-in. Owners can upload multiline credentials
and [approve SSH commands](lan-ssh.md). A denied `check` leaves storage unknown.
Follow the [route approval guide](route-approval.md) before requesting a replacement.

## Moving to 0.9.0

Update the broker front, entry service and approval worker together before updating clients.
Keep existing pairings and the current owner password. Sign in again after the restart.
Home lists pending approvals first. The default timeout is 10 minutes of inactivity.
Navigation renews the session. [Owner settings](owner-settings.md) covers recovery codes,
devices, passkeys and time zones. Passkeys require the optional verifier on the broker.

[LAN SSH](lan-ssh.md) is opt-in. Install the matching trusted-server client on a separate
machine, verify the destination host key and allow only named commands. Each agent request
requires a fresh owner decision. Existing password profiles keep their fingerprints.

### If you are coming from a version before 0.8.1

Update the broker before the clients. Existing authenticator pairings carry over. Set the
shared owner password once at the trusted broker console with `sudo valetkey-broker approval password`.
The owner web UI stays locked until that step is complete. If a password is already configured,
running the command again resets it and ends active sessions on every device.
[Sign-in and recovery](route-approval.md#owner-sign-in) covers additional devices.

## One command on every machine

`valetkey` is the same command as `valetkey-broker`, and `valetkey update` finds the machine's role
before it does anything (`valetkey role` prints it):

| Role | What `valetkey update` does |
|---|---|
| `broker`, `bellhop` | With `sudo`: fetches the branch, shows the commits and asks `y` or `n`, as described below. `sudo valetkey update --dry-run` (or `-n`) shows the same commits and installs nothing. |
| `agent`, `trusted-server`, `approver` | Says how this machine is updated (the Homebrew or `install.sh` command for its role) and prints the newest public release. It installs nothing. |

`valetkey update --role bellhop` names the role instead of finding it, for a machine where the
role is not found; it refuses a role that is not installed there. A role cannot be installed this
way: a new machine has no `valetkey` command yet, so its first installation stays `install.sh` or
the package. `valetkey update --help` lists the options. There is deliberately no `--yes`.

To update an agent machine, approver device or trusted server, run `git pull && sudo ./install.sh update`
in its ValetKey checkout (from the apt package: `sudo apt-get update && sudo apt-get upgrade && sudo valetkey-setup update`).
It installs the client again with the role, broker URL and user the machine saved, and brings ValetKey's rules for
Claude Code and Codex up to date where they are. Lines of your own for one machine go in
`/etc/valetkey/rules.local.md`: every update adds them after ValetKey's rules.

To update the version commands on an existing broker, vault, bellhop, bellhop-only agent or Proxmox
host, run `sudo ./install.sh update` from the reviewed ValetKey checkout on that
machine. This updates the CLI without restarting services or provisioning guests. For a
user-local client, use `./install.sh update --prefix "$HOME/.local/bin"`. A full
client keeps its existing subcommands. Run `valetkey-broker version` for the installed ValetKey CLI
and `valetkey-broker update` to check the latest public release. The vault's Vaultwarden has its
own command: see [Updating the vault](#updating-the-vault).

From a reviewed release checkout on an existing Proxmox host, run
`bash deploy/proxmox/update-version-tools.sh VAULT_CT_ID BROKER_VM_ID BELLHOP_VM_ID`
as root to update the CLI on the host and all three guests. Use their numeric
IDs. The command checks each role first and verifies the installed CLI version
on each machine. The broker service has its own update command below.

- **macOS (Homebrew):** run `brew update` and then `brew upgrade valetkey-agent`,
  `brew upgrade valetkey-approver` or `brew upgrade valetkey-trusted-server` for the installed role.
- **Linux (apt):** run `sudo apt-get update && sudo apt-get install --only-upgrade valetkey`, then
  `valetkey-setup` to apply the new version to the machine's role. The broker updates with
  `sudo valetkey-broker update` instead.

Read [the migration procedure](secure-setup.md#migrate-an-existing-deployment-without-breaking-its-consumers)
first. Ordinary raw routes require explicit `trusted_value_nodes`. Prepare
the policy and verify replacement consumers before the change window. No deployed state is
changed by the source test suite.

```sh
git pull
sudo ./install.sh broker      # on the broker: replaces code and units, keeps /etc/valetkey-broker and logins
./install.sh client --agent   # on an agent, using its existing install prefix
```

The broker reports its installed version in `/usr/local/libexec/valetkey-broker/VERSION` and in `./install.sh doctor`.

## Updating the broker in one command

After a one-time setup the broker fetches its own code, so nothing has to be copied to it:

```sh
sudo valetkey-broker setup https://github.com/machinarii/valetkey.git   # once
sudo valetkey-broker update                                           # each update
```

Point `setup` at this repository or at your own fork. A public repository is read over https and
needs no key. For a private one, give the `git@github.com:<owner>/<repo>.git` address instead:
`setup` then makes a read-only deploy key (the private half is encrypted with `systemd-creds`),
prints the public half for the repository's Settings → Deploy keys (leave write access off), and
prints GitHub's SSH host key fingerprint to compare with the published one.

`install` fetches the branch, shows the commit ids, the commit titles and a GitHub link to the
diff, and asks for confirmation. Enter `y` to install or `n` to cancel. The updater already
on the broker handles this prompt, so an older installation may show its earlier wording.
Code from the fetched revision runs only after approval. The updater then checks
`/etc/valetkey-broker` with the new parser, keeps a copy of the installed code, runs `install.sh broker`,
and waits until the broker ports that listened before listen again. If they do not, it puts the
previous code back and says so. `sudo valetkey-broker rollback` does the same on request, for an
update that starts but misbehaves.

Run it only from the broker's console or LAN SSH, and review the diff first: anyone who can push
to the repository decides what that command installs. There is deliberately no remote or
automatic trigger.

The bellhop updates the same way, from its own console:

```sh
sudo valetkey-bellhop setup https://github.com/machinarii/valetkey.git   # once
sudo valetkey-bellhop update                                           # each update
sudo valetkey-bellhop check                                            # afterwards: its health in one go
```

It shows the same commits and asks the same question. It then checks `/etc/bellhop/bellhop.toml`
with the new code, keeps a copy of the installed code and runs `bellhop/install-bellhop.sh`, which
ends by calling the bellhop over HTTPS. If that installer fails, the previous code is put back.
`sudo valetkey-bellhop rollback` does the same on request. Tool logins, keys and
`/etc/bellhop/bellhop.toml` are not touched either way. For a private repository the bellhop makes
its own deploy key: add it beside the broker's. A bellhop installed before this command existed
gets it from one more run of its installer.

## Updating the vault

Vaultwarden on the vault machine has its own command, run as root at that machine's console
(for a Proxmox container: `pct enter <id>` on the Proxmox host):

```sh
valetkey-vault update --dry-run    # the running version and the newest release; installs nothing
valetkey-vault update              # asks y or n first
valetkey-vault update 1.2.3        # a version you name, in place of the newest
valetkey-vault rollback            # the version and data from before the last update
```

After `y` it fetches the new image first, so a version that does not exist stops there with nothing
touched. Then it stops Vaultwarden, keeps a copy of its data in `/opt/vaultwarden/before-update`,
starts the new version and waits until it answers. If it does not answer within 90 seconds, the
copy and the previous version are put back. Vaultwarden is down for about a minute, and the broker
answers from what it already holds meanwhile. An older version than the running one is refused:
Vaultwarden's data does not go back a version.

`rollback` is for a version that starts but misbehaves. It puts back the data from before the
update, so whatever was saved to the vault since then is lost; it says so and asks first. The data
it replaces stays in `data.replaced` until the next update. Both copies are as sensitive as the
vault's own data and stay on the vault machine.

### Approving a Vaultwarden update on the broker's page

Optional, and off until you turn it on. The vault then looks once an hour. When a Vaultwarden
release has been out for 3 days, it appears under **Requests** on the broker's
entry page (`https://valetkey-broker.<tailnet>.ts.net/entry`) on an approver device. You read the
release notes from the link there and approve during your [owner session](route-approval.md#owner-sign-in). Within the hour the
vault installs that release in the same steps as `valetkey-vault update`: image first, a copy of
the data, and the previous version back if the new one does not answer. Rejecting it changes
nothing, and the same release is not asked again for a week.

Turn it on in three places, in this order:

1. **Tailnet policy:** let the vault reach the broker:
   `{"src": ["tag:vault"], "dst": ["tag:broker"], "ip": ["tcp:443"]}`
   (in [`acl.example.hujson`](../deploy/tailscale/acl.example.hujson)).
2. **Broker console:** name the vault in `/etc/valetkey-broker/routes.toml`, then install it:

   ```toml
   [security]
   vault_nodes = ["valetkey-vault"]
   ```

   ```sh
   sudo valetkey-broker routes install
   ```

3. **Vault console**, as root:

   ```sh
   valetkey-vault approval https://valetkey-broker.<tailnet>.ts.net
   ```

   It does one pass at once and says what it found: a release it proposed, one that is still
   too new, or that the broker did not let it in (step 1 or 2 is missing).

`valetkey-vault approval run` does one pass by hand, `valetkey-vault approval off` turns it off,
and `systemctl status valetkey-vault-approval` shows the last hourly pass. The wait is
`VAULT_UPDATE_WAIT_DAYS` (3) in the environment of the pass.

What an approval carries is a version number. The vault installs
`vaultwarden/server:<that version>` and only if it is newer than the running one; it takes no
image name, address or command from the broker, and uses each approval once, also when the
version fails to start. `valetkey-vault update` at the console keeps working either way.

A vault installed before this command existed gets it from one copy of
`deploy/vaultwarden/valetkey-vault.sh` to `/opt/vaultwarden/`, mode 755, and a link to it at
`/usr/sbin/valetkey-vault`. The link is there, not under `/usr/local`, because a shell opened with
`pct enter` does not search `/usr/local`.

## Approving ValetKey updates on the broker's page

Optional, and off on every machine until you turn it on there. A machine with it on looks at its
repository once an hour. Newer code appears under **Requests** on the broker's
entry page (`https://valetkey-broker.<tailnet>.ts.net/entry`), one line per machine, with the
number of commits, their titles and a link to the changes on GitHub. Approve each machine separately. Within the hour that machine installs exactly that commit in the same
steps as its console update: settings checked with the new code, a copy of the running code
kept, and the copy put back if the machine does not come up. When the branch moves on, the
waiting line moves with it; what you approved is what gets installed.

| Machine | Needs first | Turn on, at its console |
|---|---|---|
| broker | `sudo valetkey-broker setup <repository>` (done if `sudo valetkey-broker update` works) | `sudo valetkey-broker web-update on` |
| bellhop | `sudo valetkey-bellhop setup <repository>`; `broker = "https://valetkey-broker.<tailnet>.ts.net"` in `/etc/bellhop/bellhop.toml`; the bellhop in `[security] bellhop_nodes` on the broker; the tailnet grant from the bellhop to the broker | `sudo valetkey-bellhop web-update on` |
| vault | [approval of Vaultwarden updates](#approving-a-vaultwarden-update-on-the-brokers-page) turned on | `valetkey-vault web-update https://github.com/<owner>/<repo>.git` |

`web-update run` does one pass now (on the vault: `valetkey-vault approval run`), and
`web-update off` goes back to the console only. `update` and `rollback` at the console work as
before. One [owner sign-in](route-approval.md#owner-sign-in) covers multiple decisions.

The vault has no installer of its own: its ValetKey code is the `valetkey-vault` command, the
setup scripts and the version commands. It reads them from a public repository on GitHub, and
only proposes commits that change those files. The files it replaces stay in
`/opt/vaultwarden/code-before`.

An agent can tell you that an update waits. On an agent machine, `valetkey-broker updates` lists
the waiting updates (ValetKey's, Vaultwarden's and bellhop tools') with the machine, the two
versions and the approval link, and `valetkey-broker check` prints the same notice. The agent gets
names, versions and the link only, not the commit titles, and the link opens only on an approver
device. The agents' rules tell it to hand you the link and do nothing else with it.

Not proposed, and left for the console: a branch that was rewritten, and a broker update that
needs manual steps first. The hourly pass says so (`systemctl status valetkey-broker-update-web`).

This moves your yes from the machine's console to the entry page. Read
[what that changes](valetkey-threat-model.md#valetkey-updates-approved-on-the-entry-page) before
turning it on, most of all on the vault.

## Machine names

New installations join the tailnet as `valetkey-broker`, `valetkey-vault` and `valetkey-bellhop`.
An installation made before that keeps the names it has (`broker`, `vault`, `bellhop`): no update
changes a machine's name, and nothing needs doing. Where these pages write
`valetkey-broker.<tailnet>.ts.net`, read your own broker's address. The broker still finds a vault
named `vault` when `vault.env` names no address. The tags (`tag:broker`, `tag:vault`,
`tag:bellhop`) are the same either way.

To rename a machine anyway, do one machine at a time. Tailscale keeps no alias: the old address
stops working the moment the name changes, so finish each list before you start the next.

**Bellhop**, at its console:

```sh
sudo tailscale set --hostname=valetkey-bellhop
sudo /usr/local/libexec/valetkey-broker/valetkey-broker-cert    # a certificate for the new name
sudo valetkey-bellhop check
```

Then give each agent machine that calls it the new address (`/etc/bellhop/url`, or
`install.sh agent --bellhop-url`). If the broker lists the bellhop under `bellhop_nodes` in
`routes.toml`, change the name there and run `sudo valetkey-broker routes install`.

**Vault**, as root on the vault machine:

```sh
tailscale set --hostname=valetkey-vault
sed -i 's|^DOMAIN=.*|DOMAIN=https://valetkey-vault.<tailnet>.ts.net|' /opt/vaultwarden/vaultwarden.env
cd /opt/vaultwarden && docker compose up -d
tailscale serve reset && tailscale serve --bg --https=443 http://127.0.0.1:8080
```

Then, on the broker, set `VAULT_URL=https://valetkey-vault.<tailnet>.ts.net` in
`/etc/valetkey-broker/vault.env` and run `sudo valetkey-broker login` again for `local`, `infra` and
`entry`. Until those three are done the broker answers only from what it already holds. In each
Bitwarden app, log out, set the new server address and log in; a passkey or security key used as
a second factor is registered again under the new name.

**Broker**, at its console:

```sh
sudo tailscale set --hostname=valetkey-broker
sudo sed -i 's|^tailnet_name *=.*|tailnet_name = "valetkey-broker.<tailnet>.ts.net"|' /etc/valetkey-broker/entry.toml
sudo /usr/local/libexec/valetkey-broker/valetkey-broker-cert    # a certificate for the new name
sudo valetkey-broker routes check && sudo systemctl restart valetkey-broker-entry
sudo valetkey-broker check
```

From the first line until the last client is changed, that client cannot reach the broker. On
every client run `valetkey-broker set-url https://valetkey-broker.<tailnet>.ts.net`, and change the
address wherever else it is written: git remotes, MCP client settings, a policy that lists allowed
MCP addresses, model launchers, monitoring and `broker = …` in the bellhop's `bellhop.toml`. A
sign-in the broker holds keeps working; a new or repeated sign-in needs the new return address
(`…/entry/oauth/callback`) registered with that provider.

`broker/CONFIG_EPOCH` is a number that changes whenever an update needs you to do something
first (edit `/etc/valetkey-broker`, change the vault or the tailnet). `install` warns when it differs from
the installed one; the steps are listed here, newest first:

- **2** (0.5): take a snapshot or backup of the broker first. Its names on disk move from
  `relay` to `valetkey-broker`, and `valetkey-broker rollback` cannot put that back.
- **1** (first numbered epoch): raw routes need `[security].trusted_value_nodes`, see the
  migration procedure above.
