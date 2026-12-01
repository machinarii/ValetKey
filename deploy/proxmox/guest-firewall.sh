#!/bin/bash
# Run on the Proxmox host as root. Closes the LAN side of the ValetKey guests with the Proxmox
# firewall, at each guest's virtual network card: inbound traffic is dropped, except Tailscale's
# own port and, for the VMs, SSH from this host (the installers and proxmox-bellhop-run.sh use it).
# ValetKey's services listen on the tailnet address only, so nothing else has to come in.
#   deploy/proxmox/guest-firewall.sh VAULT_CT_ID BROKER_VM_ID [BELLHOP_VM_ID]
#   deploy/proxmox/guest-firewall.sh --print ...    show what would be written; change nothing
# HOST_IP overrides the address SSH is allowed from (default: this host's address on the guest's bridge).
# The datacenter firewall is left as it is: turning it on also filters traffic to this host.
# Guest rules take effect only while it is on; the script says so when it is off.
set -euo pipefail

print=no
if [ "${1:-}" = --print ]; then print=yes; shift; fi
if [[ $# -lt 2 || $# -gt 3 || "$*" =~ [^0-9\ ] ]]; then
  echo "Usage: guest-firewall.sh [--print] VAULT_CT_ID BROKER_VM_ID [BELLHOP_VM_ID]" >&2
  exit 2
fi
[ "$print" = yes ] || [ "$(id -u)" = 0 ] || { echo "Run as root on the Proxmox host." >&2; exit 1; }
marker="# ValetKey guest firewall (deploy/proxmox/guest-firewall.sh)"

for id in "$@"; do
  if pct status "$id" >/dev/null 2>&1; then tool=pct; else tool=qm; fi
  net=$("$tool" config "$id" | sed -n 's/^net0: //p')
  [ -n "$net" ] || { echo "Guest $id has no net0." >&2; exit 1; }
  rules="IN ACCEPT -p udp -dport 41641 -log nolog # Tailscale direct connections"
  if [ "$tool" = qm ]; then  # the vault container is managed with pct, not SSH
    bridge=$(printf '%s' "$net" | sed -n 's/.*bridge=\([^,]*\).*/\1/p')
    host=${HOST_IP:-$(ip -4 -o addr show dev "$bridge" 2>/dev/null | awk 'NR==1 {print $4}' | cut -d/ -f1 || true)}
    [ -n "$host" ] || { echo "No IPv4 address on $bridge. Set HOST_IP to this host's LAN address." >&2; exit 1; }
    rules="IN SSH(ACCEPT) -source $host -log nolog # this Proxmox host only
$rules"
  fi
  file=/etc/pve/firewall/$id.fw
  if [ -e "$file" ] && ! grep -qxF "$marker" "$file"; then
    echo "$file exists and was not written by this script. Merge the rules by hand; nothing changed for $id." >&2
    exit 1
  fi
  body="$marker
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT
dhcp: 1

[RULES]
$rules"
  net=${net//,firewall=0/}
  case ",$net," in *,firewall=1,*) ;; *) net="$net,firewall=1" ;; esac
  if [ "$print" = yes ]; then
    printf '== %s\n%s\n== %s set %s --net0 %s\n\n' "$file" "$body" "$tool" "$id" "$net"
    continue
  fi
  # The rules go in before the network card starts using them, so SSH from this host never drops.
  mkdir -p /etc/pve/firewall
  printf '%s\n' "$body" > "$file"
  "$tool" set "$id" --net0 "$net"
  echo "Guest $id: inbound dropped at net0 (rules in $file)"
done

[ "$print" = no ] || exit 0
if ! pvesh get /cluster/firewall/options --output-format json | grep -Eq '"enable" *: *1'; then
  cat <<'EOF'

The datacenter firewall is off, so these rules are not applied yet.
Turning it on also filters traffic to this host: by default only its local network reaches the
web console (8006) and SSH. Keep a session open on the host, then turn it on under
Datacenter > Firewall > Options, or with: pvesh set /cluster/firewall/options --enable 1
EOF
fi
echo "Check: SSH to a guest's LAN address from another LAN device should time out; from this host it should work."
