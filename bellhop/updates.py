#!/usr/bin/python3 -I
"""bellhop updates: tell the owner about a newer release of a listed tool, and install the one they approved.

Run as root on the bellhop from bellhop-update.timer, never by a caller.

  updates.py                   propose newer releases; install approved ones
  updates.py --rollback TOOL   put back the version from before the last update (at the console)

A tool takes part only if bellhop.toml says where its releases come from:  update = "npm:PACKAGE"
A tool an agent asked for (valetkey-bellhop --request cli) is installed here once the owner approved
it on the broker's page: the newest release of that npm package. The owner then signs it in and
adds it to bellhop.toml at the console; until then nothing can call it.
The owner approves a release on the broker's approval page with an authenticator code. What gets
installed is that one release of the package named in bellhop.toml: an approval carries no
command and no address, and one for another package is ignored. A release is proposed once it
has been out for bellhop.update_wait_days (3 by default), so a bad one has time to be withdrawn.
"""
import argparse
import datetime
import http.client
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server  # noqa: E402

VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}")
STATE = "/var/lib/bellhop-update/state.json"
NPM = "/usr/bin/npm"


def registry(package):
    """npm's public record of a package: its newest version and when each one came out."""
    url = "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@")
    with urllib.request.urlopen(url, timeout=30) as resp:
        return json.loads(resp.read(64 << 20))


def installed(package, run):
    out = run([NPM, "ls", "-g", "--depth=0", "--json", package], capture_output=True, timeout=120)
    try:
        version = json.loads(out.stdout)["dependencies"][package]["version"]
    except (ValueError, KeyError, TypeError):
        return None
    return version if isinstance(version, str) and VERSION.fullmatch(version) else None


def install(package, version, run):
    """True when exactly this release is installed afterwards."""
    run([NPM, "install", "-g", "--silent", f"{package}@{version}"], capture_output=True, timeout=900)
    return installed(package, run) == version


def propose(cfg, name, package, have, now, fetch):
    """File a proposal for the newest release, once it has been out long enough. What was done, in words."""
    try:
        doc = fetch(package)
        new = doc["dist-tags"]["latest"]
        out = datetime.datetime.fromisoformat(doc["time"][new].replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "could not read the release list"
    if not (isinstance(new, str) and VERSION.fullmatch(new)):  # also leaves out pre-releases
        return "newest release has no plain version number"
    if new == have:
        return "up to date"
    if (now - out).days < cfg["update_wait_days"]:
        return f"{new} is out, proposed after {cfg['update_wait_days']} days"
    spec = {"bellhop": "update", "tool": name, "source": "npm:" + package, "from": have, "to": new,
            "released": out.date().isoformat()}
    try:
        status, _ = server.broker_call(cfg, "POST", "/v1/route-requests", spec)
    except (OSError, http.client.HTTPException):
        return "the broker could not be reached"
    return {201: f"{new} proposed to the owner", 409: f"{new} is approved"}.get(status, f"proposal refused ({status})")


def run_once(cfg, state, run=subprocess.run, fetch=registry, now=None):
    """One pass: install what the owner approved, then propose what is newer. Returns report lines."""
    now, lines = now or datetime.datetime.now(datetime.timezone.utc), []
    tools = {n: t["update"].partition(":")[2] for n, t in cfg["tools"].items() if t["update"]}
    try:
        status, raw = server.broker_call(cfg, "GET", "/v1/bellhop-grants")
        answer = json.loads(raw) if status == 200 else {}
        approved, installs = answer.get("updates", []), answer.get("installs", [])
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        approved, installs, status = [], [], 0
    if status != 200:
        lines.append(f"FAIL  could not ask the broker for approved updates ({status or 'unreachable'})")
    for u in approved if isinstance(approved, list) else []:
        # Each approval is checked against this machine's own configuration before anything runs.
        if not (isinstance(u, dict) and all(isinstance(u.get(k), str) for k in ("id", "tool", "source", "version"))
                and u["tool"] in tools and u["source"] == "npm:" + tools[u["tool"]]
                and VERSION.fullmatch(u["version"]) and u["id"] not in state["done"]):
            continue
        name, package = u["tool"], tools[u["tool"]]
        have = installed(package, run)
        state["done"] = [*state["done"], u["id"]][-200:]  # one try per approval, also when it fails
        if have == u["version"]:
            continue
        if install(package, u["version"], run):
            state["previous"][name] = have
            lines.append(f"ok    {name} {have} -> {u['version']} (approved on the broker's page)")
        else:
            back = bool(have) and install(package, have, run)
            lines.append(f"FAIL  {name}: {u['version']} did not install; "
                         + (f"{have} is back in place" if back else "check the tool at the console"))
    for i in installs if isinstance(installs, list) else []:
        # Checked here again: an npm package by its plain name, asked for once, not installed yet.
        if not (isinstance(i, dict) and all(isinstance(i.get(k), str) for k in ("id", "tool", "source"))
                and server.UPDATE_SOURCE.fullmatch(i["source"]) and i["id"] not in state["done"]):
            continue
        package = i["source"].partition(":")[2]
        state["done"] = [*state["done"], i["id"]][-200:]
        if installed(package, run):
            continue
        run([NPM, "install", "-g", "--silent", package], capture_output=True, timeout=900)
        have = installed(package, run)
        lines.append(f"ok    installed {package} {have} (approved on the broker's page): sign it in and add "
                     f"[tool.{i['tool']}] to bellhop.toml at the console" if have else
                     f"FAIL  {package} did not install; check it at the console")
    for name, package in sorted(tools.items()):
        have = installed(package, run)
        lines.append(f"      {name} {have}: " + (propose(cfg, name, package, have, now, fetch) if have else
                                               f"{package} is not installed with npm -g"))
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(prog="updates.py")
    ap.add_argument("--config", default="/etc/bellhop/bellhop.toml")
    ap.add_argument("--rollback", metavar="TOOL")
    args = ap.parse_args(argv)
    cfg = server.load(args.config)
    try:
        with open(STATE) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {"done": [], "previous": {}}
    if args.rollback:
        tool, old = cfg["tools"].get(args.rollback), state["previous"].get(args.rollback)
        if not (tool and tool["update"] and old):
            sys.exit(f"no earlier version of {args.rollback} is recorded")
        ok = install(tool["update"].partition(":")[2], old, subprocess.run)
        sys.exit(None if ok else f"{args.rollback} {old} did not install")
    if not cfg["broker"]:
        return  # web approvals are off: updates and installs are the console's
    lines = run_once(cfg, state)
    os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
    with open(STATE + ".new", "w") as f:
        json.dump(state, f)
    os.replace(STATE + ".new", STATE)
    print("\n".join(lines))
    sys.exit(1 if any(line.startswith("FAIL") for line in lines) else 0)


if __name__ == "__main__":
    main()
