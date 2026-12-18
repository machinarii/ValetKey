#!/usr/bin/python3 -I
"""Offline owner preflight. Checks local policy only, with no database or network."""
import argparse
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from brokerlib.routes import load_entry_config, load_routes, RoutesError
from brokerlib.approvals import Refused
from brokerlib.workloads import policy


def check(root):
    path = root / "routes.toml"
    routes = load_routes(path)
    entry = load_entry_config(root / "entry.toml")
    routes.validate_owners(entry.owner_nodes)
    cfg, _, grants, pins = policy(SimpleNamespace(routes=path, policy=lambda: (routes, entry)))
    print(f"Valid policy for {len(cfg['agents'])} agents, {len(grants)} bundle assignments and {len(pins)} pins.")
    print("Verify each device ID separately. All unlisted devices will be denied.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path("/etc/valetkey-broker"))
    try:
        check(parser.parse_args().directory)
    except (Refused, RoutesError, TypeError, ValueError, OSError, KeyError, AttributeError):
        sys.exit("Policy invalid or inaccessible. Check routes.toml, entry.toml and workloads.toml.")
