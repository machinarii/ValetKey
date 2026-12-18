#!/usr/bin/python3 -I
"""Print a dedicated Linux agent UID's nftables policy for owner review. Never apply it here."""
import argparse
import ipaddress


def rules(uid, address):
    ip = ipaddress.IPv4Address(address)
    if not 1000 <= uid < 65534 or ip not in ipaddress.ip_network("100.64.0.0/10"):
        raise ValueError("expected a dedicated non-system UID and the broker's tailnet IPv4 address")
    return f"""table inet valetkey_{uid} {{
  chain output {{
    type filter hook output priority 0; policy accept;
    meta skuid {uid} oifname "tailscale0" ip daddr {ip} tcp dport 443 accept
    meta skuid {uid} counter drop
  }}
}}"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uid", type=int)
    parser.add_argument("broker_ipv4")
    args = parser.parse_args()
    try:
        print(rules(args.uid, args.broker_ipv4))
    except ValueError as error:
        parser.error(str(error))
