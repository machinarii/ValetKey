# Updating ValetKey

Both version commands use Python 3.9+ and its standard library. `valetkey-broker version` works offline. `valetkey-broker update` (available since 0.2.1) checks public GitHub tags anonymously and prints the newest stable version. It needs DNS, direct outbound HTTPS to `api.github.com` on TCP 443 and a working TLS trust store. It bypasses environment proxy settings. The check runs independently of Git, the broker and the vault. On the broker with `sudo`, `valetkey-broker update` goes further and installs the broker's own update; it shows what changes and asks first.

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

A vault installed before this command existed gets it from one copy of
`deploy/vaultwarden/valetkey-vault.sh` to `/opt/vaultwarden/`, mode 755, and a link to it at
`/usr/sbin/valetkey-vault`. The link is there, not under `/usr/local`, because a shell opened with
`pct enter` does not search `/usr/local`.

`broker/CONFIG_EPOCH` is a number that changes whenever an update needs you to do something
first (edit `/etc/valetkey-broker`, change the vault or the tailnet). `install` warns when it differs from
the installed one; the steps are listed here, newest first:

- **2** (0.5): take a snapshot or backup of the broker first. Its names on disk move from
  `relay` to `valetkey-broker`, and `valetkey-broker rollback` cannot put that back.
- **1** (first numbered epoch): raw routes need `[security].trusted_value_nodes`, see the
  migration procedure above.
