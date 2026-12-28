# Vault item name cleanup

The broker installer queues one cleanup pass after installing the route configuration and provisioning TLS. The entry service runs it in the background with its existing vault account. A fresh installation waits for the first successful entry login. Ordinary service restarts, update previews and installations on other machines do not schedule a pass.

**Before updating**, check whether a service outside ValetKey looks up an item by its exact spelling. The broker cannot discover those consumers. To keep all names unchanged, put `enabled = false` at the top of `/etc/valetkey-broker/name-cleanup.toml` before updating. The file is optional.

## What changes

A unique login named `Reports_API Key` can become `reports-api-key` in the same managed collection. Cleanup lowercases ASCII letters and joins runs of spaces, underscores and hyphens with a single hyphen. Project items in a nested collection must match the project name and end in `-dev`, `-qa` or `-prod`.

The entry service syncs before planning and before each change. It checks the item ID, the current record and the latest policy, edits the name in place, then syncs and verifies the result. It never merges records, moves collections, rotates credentials or deletes backups.

The following cases stay unchanged.

- An active configuration references the source or destination through a route, a `/notes` field, a secondary header or a project pattern. A new name could also interfere with a fixed-key proxy lookup.
- Multiple items have the same normalized name, the destination exists, or the item is outside a single managed collection.
- A name belongs to a known certificate bundle, pending request, backup family or Claude setup-token grant.

The broker leaves different, valid names alone unless an exact migration is configured. A name ending in `/notes` is a field reference. Keep the base name in the vault. Neither a denied check nor a missing route establishes that an item needs renaming.

## Optional exact migrations

On the trusted broker console, use `sudoedit /etc/valetkey-broker/name-cleanup.toml` to record known name changes before installing. Use item names only. Keep the file owned by root, readable by the entry service and writable only by root. For example, use group `valetkey-broker-entry` and mode `0640`.

```toml
[local]
reports-service-old = "reports-service"

[infra]
reports-token-shop-qa = "reports-key-shop-qa"
```

The left side is the existing name. Mappings apply to one organization and follow the same safety checks. Conflicting destinations and rename chains stop the pass. Remove completed mappings so they cannot affect a future item that reuses an old name.

## Verify and recover

On the broker console, check the latest summary after installation or first login.

```sh
sudo journalctl -u valetkey-broker-entry.service -g 'ValetKey name cleanup' -n 1 --no-pager
```

The summary records counts only. Run `sudo valetkey-broker check local` and `sudo valetkey-broker check infra` privately on the broker to review names, collection visibility and route failures. Do not share full logs or inventories.

If synchronization or verification fails, the pass stops. Earlier changes can remain in place. Check both names before retrying. Review any skipped dependencies with their owners. To queue another pass, rerun the broker installer from the reviewed checkout. Rolling back broker code does not undo vault edits. Restore an old spelling only after checking its consumers and confirming the old name is free.
