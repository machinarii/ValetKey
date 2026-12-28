"""One broker-local inventory pass per installation. No HTTP or agent entry point."""
from collections import Counter
from pathlib import Path
import re
import stat
import tomllib

from . import routes
from .bwclient import Bw, BwError, split_ref

MARKER = "name-cleanup.pending"
# Only known migrations belong here. Never guess that two valid service names are aliases.
RENAMES = {}


def read_mappings(path):
    """Optional administrator-specified semantic renames, separate from the public repo."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return dict(RENAMES)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("untrusted cleanup policy")
    with path.open("rb") as f:
        return parse_mappings(tomllib.load(f))


def parse_mappings(cfg):
    enabled = cfg.get("enabled", True)
    if not isinstance(enabled, bool) or set(cfg) - {"enabled", *routes.ORGS}:
        raise ValueError("invalid cleanup policy")
    names = dict(RENAMES)
    for org in routes.ORGS:
        if not isinstance(cfg.get(org, {}), dict):
            raise ValueError("expected a table of item names")
        for old, new in cfg.get(org, {}).items():
            if (not isinstance(new, str) or old == new
                    or any(routes.validate_item_name(n, None) or "backup" in n.split("-")
                           or n.startswith("claude-code-oauth-") for n in (old, new))):
                raise ValueError("invalid rename")
            names[org, old] = new
    destinations = {(org, new) for (org, old), new in names.items()}
    if len(destinations) != len(names) or destinations.intersection(names):
        raise ValueError("chained or conflicting renames")
    return names if enabled else None


def routes_using(policy, name, org):
    """Find dependencies by base item. Authorization still matches the full field reference."""
    used = []
    for table in vars(policy).values():
        if not isinstance(table, dict):
            continue
        for rule in table.values():
            if rule.org != org:
                continue
            refs = (getattr(rule, "item", ""), *getattr(rule, "also", {}).values())
            if (any(split_ref(ref)[0] == name for ref in refs)
                    or routes.match_item(name, getattr(rule, "items", ()))):
                used.append(rule.name)
    return sorted(used)


def canonical(name):
    if not re.fullmatch(r"[A-Za-z0-9 _-]{1,128}", name):
        return None
    return re.sub(r"[-_ ]+", "-", name.strip().lower()) or None


def inventory(bw, block):
    items = bw.list_items(block["org_id"])
    if not isinstance(items, list) or not all(
            isinstance(i, dict) and isinstance(i.get("id"), str) and i["id"]
            and i.get("organizationId") == block["org_id"] and isinstance(i.get("name"), str)
            and isinstance(i.get("collectionIds"), list) for i in items):
        raise BwError("incomplete inventory")
    if len({i["id"] for i in items}) != len(items):
        raise BwError("ambiguous inventory")
    return items


def verify_collections(bw, org, block):
    # A cached collection ID could now refer to a different project.
    parent = block.get("collection") or org + "-broker-collection"
    visible = [c for c in bw.list_collections(block["org_id"])
               if c["name"] == parent or c["name"].startswith(parent + "/")]
    if (len(visible) != len(block["collections"])
            or {c["name"]: c["id"] for c in visible} != block["collections"]):
        raise BwError("collection inventory changed")


def plan(org, block, items, policy, store, mappings):
    parent = block.get("collection") or org + "-broker-collection"
    collections = {v: k for k, v in block["collections"].items()}
    if not block["collections"].get(parent) or not all(collections) or len(collections) != len(block["collections"]):
        raise BwError("incomplete collections")
    counts = Counter(canonical(i["name"]) for i in items)
    protected = {n for n, owner in store.suspects() if owner == org}
    protected.update(n[len(org)+1:] for n in store.aside("similar") if n.startswith(org + "/"))
    for request in store.pending():
        if request.org == org:
            protected.add(request.name)
            if request.flags.get("kind") == "certificate-bundle":
                protected.add(request.name + "-key")
    for owner, leaf in store.certificate_bundles():
        if owner == org:
            protected.update((leaf, leaf + "-key"))
    for item in items:
        name = canonical(item["name"])
        if name and routes.BACKUP_RE.search(name):
            protected.add(routes.BACKUP_RE.sub("", name))
    destinations = Counter(mappings.get((org, item["name"]), canonical(item["name"])) for item in items)
    changes, review = [], 0
    for item in items:
        old = item["name"]
        base = canonical(old)
        target = mappings.get((org, old), base)
        if routes.BACKUP_RE.search(old):
            continue
        if old == target and counts[base] == 1:
            continue
        ids = item["collectionIds"]
        collection = collections.get(ids[0]) if len(ids) == 1 else None
        project = None
        if collection and collection.startswith(parent + "/"):
            project = collection[len(parent)+1:]
        # No additional grants, including project globs or substring matches by fnox.
        if (not base or not target or routes.validate_item_name(target, project)
                or "backup" in base.split("-") or target.startswith("claude-code-oauth-")
                or destinations[target] != 1 or (org, target) in mappings
                or counts[base] != 1 or (base != target and counts[target])
                or item.get("type") != 1 or item.get("deletedDate") or item.get("edit") is False
                or (collection != parent and not (project and routes.NAME_RE.fullmatch(project)
                       and re.fullmatch(r".+-" + re.escape(project) + r"-(dev|qa|prod)", target)))
                or any(n in protected or routes_using(policy, n, org) for n in (old, base, target))
                or any(r.org == org and not r.direct and split_ref(r.item)[0] in target
                       for r in policy.api.values())):
            review += 1
            continue
        changes.append((item, target))
    return changes, review


def migrate(entry, routes_path, mappings):
    renamed = review = 0
    with entry.write_lock:
        session = None
        touched = set()
        try:
            session = Bw(env=entry.bw_env).unlock(entry.unlock_file)
            if not session:
                raise BwError("unlock failed")
            bw = Bw(env={**entry.bw_env, "BW_SESSION": session})
            bw.sync()
            policy = routes.load_routes(routes_path)
            if len({entry.org_ids[o]["org_id"] for o in routes.ORGS if entry.org_ids[o]["org_id"]}) != len(routes.ORGS):
                raise BwError("ambiguous organizations")
            plans = {}
            for org in routes.ORGS:
                block = entry.org_ids[org]
                changes, skipped = plan(org, block, inventory(bw, block), policy, entry.store, mappings)
                if changes:
                    verify_collections(bw, org, block)
                plans[org] = changes
                review += skipped
            for org, changes in plans.items():
                block = entry.org_ids[org]
                for before, target in changes:
                    # Re-read both names, the item and policy immediately before each edit.
                    bw.sync()
                    verify_collections(bw, org, block)
                    current, _ = plan(org, block, inventory(bw, block),
                                      routes.load_routes(routes_path), entry.store, mappings)
                    if (before, target) not in current:
                        raise BwError("inventory changed")
                    touched.add(org)
                    bw.rename_item(before["id"], target, expected=before)
                    bw.sync()
                    after = inventory(bw, block)
                    matches = [i for i in after if canonical(i["name"]) == target]
                    if len(matches) != 1 or matches[0]["name"] != target or any(
                            matches[0].get(k) != v for k, v in before.items()
                            if k not in ("name", "revisionDate", "object")):
                        raise BwError("verify migration")
                    renamed += 1
        finally:
            try:
                Bw(env={**entry.bw_env, **({"BW_SESSION": session} if session else {})}).lock()
            finally:
                for org in touched:
                    entry.refresh(org)
    return renamed, review


def run_pending(ctx, state):
    marker = Path(state).with_name(MARKER)
    try:
        if not marker.is_file():
            return
        marker.unlink()  # Never automatically replay an uncertain edit on a service restart.
        path = Path(ctx["routes_path"])
        mappings = read_mappings(path.with_name("name-cleanup.toml"))
        if mappings is None:
            print("ValetKey name cleanup disabled by owner", flush=True)
            return
        renamed, review = migrate(ctx["entry"], path, mappings)
        print(f"ValetKey name cleanup: {renamed} renamed, {review} need review", flush=True)
    except Exception:
        # Never copy vault diagnostics or untrusted item names into the journal.
        print("ValetKey name cleanup stopped. Check the vault and routes before retrying.", flush=True)
