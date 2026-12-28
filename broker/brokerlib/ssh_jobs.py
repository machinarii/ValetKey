"""Owner-defined LAN SSH jobs. This broker never connects to the destination."""
import hashlib
import json
import re
import tomllib
from dataclasses import dataclass

from .approvals import Refused


def executable(name):
    if name == "health":
        return "/usr/bin/uptime"
    if name == "ssh-service":
        return "/usr/bin/systemctl is-active --quiet ssh.service"
    if isinstance(name, str) and re.fullmatch(r"task-[a-z][a-z0-9-]{0,39}", name):
        return "/usr/local/libexec/valetkey/" + name
    raise ValueError("Unknown SSH command")


@dataclass(frozen=True)
class Profile:
    worker: str
    stable: str
    agents: list
    commands: list
    fingerprint: str
    route: str
    binding: str
    auth: str
    item: str

    def allows(self, source, scope):
        return source in self.agents and scope in self.commands

    def scope(self, command):
        return command + " via " + self.worker + (" (SSH key)" if self.auth == "key" else "")


def profiles(store, routes, owners, pins):
    """Invalid or removed profiles close access without blocking unrelated jobs."""
    try:
        with (store.routes.parent / "ssh-jobs.toml").open("rb") as stream:
            config = tomllib.load(stream)
    except (OSError, ValueError, RecursionError):
        return {}
    result = {}
    for alias, spec in config.items():
        try:
            if not re.fullmatch("[a-z][a-z0-9-]{0,62}", alias) or not isinstance(spec, dict):
                continue
            if set(spec) != {"worker", "stable", "agents", "commands", "fingerprint", "route"}:
                continue
            worker, stable = spec["worker"], spec["stable"]
            agents, commands = spec["agents"], spec["commands"]
            if not (routes.may_read_values(worker) and worker not in owners
                    and re.fullmatch("n[A-Za-z0-9]+CNTRL", stable) and stable not in pins.values()
                    and isinstance(agents, list) and agents and all(node in pins for node in agents)
                    and isinstance(commands, list) and commands
                    and re.fullmatch("[a-f0-9]{64}", spec["fingerprint"])):
                continue
            org, route = spec["route"].split("/")
            grant = routes.values[route]
            if grant.org != org or grant.nodes != [worker] or grant.claude_setup_token:
                continue
            bound = [alias, spec, grant.item, [executable(name) for name in commands]]
            binding = hashlib.sha256(json.dumps(bound, sort_keys=True).encode()).hexdigest()
            auth = "key" if grant.item.endswith("/notes") else "password"
            result[alias] = Profile(worker, stable, agents, commands, spec["fingerprint"],
                                    spec["route"], binding, auth, grant.item)
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return result


def worker_profile(profiles, who, stable, body):
    profile = profiles.get(body.get("target")) if isinstance(body.get("target"), str) else None
    fields = {"action", "target", "scope", "fingerprint", "route", "command"}
    if profile and profile.auth == "key":
        fields.add("auth")
    if body["action"] == "ssh-finish":
        fields.update(("id", "claim", "result"))
    if not (profile and profile.worker == who and profile.stable == stable
            and set(body) == fields and body["scope"] in profile.commands
            and body.get("auth", "password") == profile.auth
            and executable(body["scope"]) == body["command"]
            and profile.fingerprint == body["fingerprint"] and profile.route == body["route"]):
        raise Refused(403, "SSH worker or profile not approved")
    return profile
