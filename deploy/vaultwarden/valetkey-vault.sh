#!/bin/bash
# valetkey-vault: update the vault's Vaultwarden from the vault machine's own console.
# Usage: valetkey-vault update [VERSION] [-n|--dry-run]
#        valetkey-vault rollback
#        valetkey-vault approval BROKER-ADDRESS | off | run
#
# update    shows the running version and the one it would install (Vaultwarden's newest release,
#           or VERSION) and asks y or n. After y it fetches the image first, so a version that does
#           not exist stops there with nothing touched. Then it stops Vaultwarden, keeps a copy of
#           its data, starts the new version and waits until it answers. If it does not, the copy
#           and the previous version are put back.
# rollback  puts back the data and the version the last update replaced. Whatever was saved to
#           the vault since then is lost, so it asks first.
# approval  BROKER-ADDRESS (https://valetkey-broker.<tailnet>.ts.net) turns on approval from the
#           broker's entry page: once an hour this machine tells the broker about a Vaultwarden
#           release that has been out for 3 days, and installs the one you approved there with your
#           authenticator code, in the same steps as update. `off` turns it off again; `run` does
#           one pass now and shows what it did. On the broker, this machine must be in
#           [security] vault_nodes, and the tailnet must let it reach the broker on port 443.
#
# There is no --yes: an update needs your y here, or your approval on the broker's page.
# Run as root in the vault machine (a Proxmox container: pct enter <id>).
# The copy in before-update/ is as sensitive as the vault's data; the next update replaces it.
set -euo pipefail
dir=${VALETKEY_VAULT_DIR:-/opt/vaultwarden}  # tests point this at a temporary folder
[ -n "${VALETKEY_VAULT_DIR:-}" ] || [ "$(id -u)" = 0 ] || { echo "Run as root." >&2; exit 1; }
keep=$dir/before-update
START_WAIT=${VAULT_START_WAIT:-90}
VERSION='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$'
usage="usage: valetkey-vault update [VERSION] [-n|--dry-run] | rollback | approval BROKER-ADDRESS|off|run"
units=${VALETKEY_VAULT_UNITS:-/etc/systemd/system}  # tests point this at a temporary folder too
RELEASES=https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest
ok()   { echo "ok    $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }

running() {  # the version of the container that runs now, else the one compose.yaml names
  local image
  image=$(docker inspect -f '{{.Config.Image}}' vaultwarden 2>/dev/null) \
    || image=$(sed -n 's/^ *image: *//p' compose.yaml | head -1)
  echo "${image##*:}"
}

alive() {  # Vaultwarden answers on its own port within START_WAIT seconds
  local i
  for ((i = 0; i < START_WAIT; i++)); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8080/alive || true)" != 200 ] || return 0
    sleep 1
  done
  return 1
}

start() {  # $1: the version compose.yaml names from now on
  sed -i "s|^\( *image: *vaultwarden/server:\).*|\1$1|" compose.yaml
  docker compose up -d >/dev/null
}

ask() {
  local answer
  while :; do
    IFS= read -r -p "$1 [y/n] " answer || answer=n
    case $answer in
      y) return 0 ;;
      n) echo "Nothing changed."; exit 1 ;;
      *) echo "Enter y or n." >&2 ;;
    esac
  done
}

restore() {  # the kept data and version run again; the data they replace goes to data.replaced
  docker compose stop >/dev/null 2>&1 || true
  rm -rf data.replaced
  [ ! -e data ] || mv data data.replaced
  cp -a "$keep/data" data
  start "$(cat "$keep/VERSION")"
}

newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$2" ]; }

install_version() {  # $1 runs now, $2 is wanted; the caller has the owner's yes
  local cur=$1 want=$2
  [ -d data ] || fail "no data folder in $dir"
  docker pull -q "vaultwarden/server:$want" >/dev/null || fail "could not fetch vaultwarden/server:$want; nothing changed"
  ok "image vaultwarden/server:$want fetched"
  docker compose stop >/dev/null
  rm -rf "$keep" data.replaced
  (umask 077; mkdir "$keep")
  if ! cp -a data "$keep/data"; then
    rm -rf "$keep"
    start "$cur"
    fail "could not copy the data (disk full?); $cur is running again, nothing changed"
  fi
  echo "$cur" > "$keep/VERSION"
  ok "data of $cur kept in $keep"
  start "$want"
  if alive; then
    ok "Vaultwarden $want answers"
    echo "If it misbehaves: valetkey-vault rollback"
    return 0
  fi
  echo "FAIL  $want did not answer within ${START_WAIT}s: putting $cur and its data back" >&2
  restore
  alive || fail "$cur did not come back either; see: docker compose logs (in $dir)"
  fail "$want not installed; $cur is running again with its data"
}

kept() { [ -d "$keep/data" ] && [[ $(cat "$keep/VERSION" 2>/dev/null) =~ $VERSION ]]; }

cmd_update() {
  local want='' only='' cur arg
  for arg in "$@"; do
    case $arg in
      -n|--dry-run) only=yes ;;
      -*) echo "$usage" >&2; exit 2 ;;
      *) want=$arg ;;
    esac
  done
  cur=$(running)
  [[ $cur =~ $VERSION ]] || fail "cannot tell which Vaultwarden version runs here (is the container up? docker ps)"
  if [ -z "$want" ]; then  # GitHub's answer is used only if it is a plain version number
    want=$(curl -fsS --max-time 20 "$RELEASES" \
           | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1) || want=''
    [ -n "$want" ] || fail "could not ask GitHub for the newest release; name one: valetkey-vault update 1.2.3"
  fi
  [[ $want =~ $VERSION ]] || fail "that is not a version number like 1.2.3"
  echo "Running:   $cur"
  echo "Available: $want"
  if [ "$want" = "$cur" ]; then
    # compose.yaml may still name something else (an edit that was never started): make it say what runs.
    sed -i "s|^\( *image: *vaultwarden/server:\).*|\1$cur|" compose.yaml
    ok "already on $cur"
    return 0
  fi
  newer "$cur" "$want" \
    || fail "$want is older than $cur; Vaultwarden's data cannot go back a version"
  echo "Review:    https://github.com/dani-garcia/vaultwarden/releases/tag/$want"
  if [ -n "$only" ]; then
    echo "Nothing installed (--dry-run). To install $want: valetkey-vault update $want"
    return 0
  fi
  ask "Install $want? Vaultwarden stops for about a minute."

  install_version "$cur" "$want"
}

cmd_rollback() {
  local old
  kept || fail "no copy from an earlier update in $keep"
  old=$(cat "$keep/VERSION")
  echo "This puts back Vaultwarden $old with its data from before the last update."
  echo "Whatever was saved to the vault since then is lost."
  ask "Put $old back?"
  restore
  alive || fail "$old did not answer within ${START_WAIT}s; see: docker compose logs (in $dir)"
  ok "Vaultwarden $old answers; the data it replaced is in $dir/data.replaced"
}

approval_run() {  # one pass: install what the owner approved on the broker's page, then propose what is newer
  local broker cur reply id want doc out age status days=${VAULT_UPDATE_WAIT_DAYS:-3}
  broker=$(cat approval-broker 2>/dev/null) || fail "web approval is off; turn it on: valetkey-vault approval BROKER-ADDRESS"
  cur=$(running)
  [[ $cur =~ $VERSION ]] || fail "cannot tell which Vaultwarden version runs here (is the container up? docker ps)"
  reply=$(curl -fsS --max-time 30 "$broker/entry/v1/bellhop-grants") && jq -e '.updates | type == "array"' <<< "$reply" >/dev/null \
    || fail "could not ask the broker for approved updates (is this machine in the broker's vault_nodes, and may it reach the broker?)"
  # An approval names a version and nothing else. It is used once, also when the version fails to start.
  while IFS=$'\t' read -r -u 3 id want; do  # fd 3: docker must not read the list
    [[ $id =~ ^[a-f0-9]{40}$ && $want =~ $VERSION ]] || continue
    ! grep -qxF "$id" approval-done 2>/dev/null || continue
    echo "$id" >> approval-done
    newer "$cur" "$want" || continue
    echo "Approved on the broker's page: $cur -> $want"
    install_version "$cur" "$want"
    cur=$want
  done 3< <(jq -r '.updates[] | select(.tool == "vaultwarden" and .source == "docker:vaultwarden/server")
                  | [.id, .version] | @tsv' <<< "$reply")
  doc=$(curl -fsS --max-time 20 "$RELEASES") || fail "could not ask GitHub for the newest release"
  want=$(jq -r '.tag_name // empty' <<< "$doc") && out=$(jq -r '.published_at // empty' <<< "$doc") \
    && [[ $want =~ $VERSION && ${out%%T*} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] \
    || fail "GitHub's newest release has no plain version number and date"
  out=${out%%T*}
  newer "$cur" "$want" || { ok "$cur is the newest release"; return 0; }
  age=$(( ($(date -u +%s) - $(date -u -d "$out" +%s)) / 86400 ))
  [ "$age" -ge "$days" ] || { ok "$want is out since $out; proposed once it has been out $days days"; return 0; }
  status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -H 'Content-Type: application/json' \
           -d "{\"vault\":\"update\",\"from\":\"$cur\",\"to\":\"$want\",\"released\":\"$out\"}" \
           "$broker/entry/v1/route-requests") || status=000
  case $status in
    201) ok "$want proposed: approve it at $broker/entry" ;;
    409) ok "$want is approved; it installs on the next pass" ;;
    403) echo "      $want not proposed: you rejected it, or the broker's vault_nodes does not name this machine" ;;
    *) fail "the broker did not take the proposal for $want ($status)" ;;
  esac
}

cmd_approval() {
  local tool
  tool=$(readlink -f "$0")
  case ${1:-} in
    run) approval_run ;;
    off)
      systemctl disable --now valetkey-vault-approval.timer >/dev/null 2>&1 || true
      rm -f "$units"/valetkey-vault-approval.{service,timer} approval-broker
      systemctl daemon-reload
      ok "web approval is off; updates need: valetkey-vault update" ;;
    https://*)
      [[ $1 =~ ^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] || fail "expected the broker's address, like https://valetkey-broker.<tailnet>.ts.net"
      echo "$1" > approval-broker
      printf '%s\n' '[Unit]' 'Description=ValetKey vault: install the Vaultwarden release the owner approved' \
        'After=network-online.target docker.service' '[Service]' 'Type=oneshot' "ExecStart=$tool approval run" \
        > "$units/valetkey-vault-approval.service"
      printf '%s\n' '[Unit]' 'Description=ValetKey vault: hourly look for an approved Vaultwarden release' \
        '[Timer]' 'OnCalendar=hourly' 'RandomizedDelaySec=600' 'Persistent=true' '[Install]' 'WantedBy=timers.target' \
        > "$units/valetkey-vault-approval.timer"
      systemctl daemon-reload
      systemctl enable --now valetkey-vault-approval.timer >/dev/null
      ok "web approval is on: this machine asks $1 once an hour"
      approval_run ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
}

case ${1:-} in
  -h|--help) sed -n '2,23s/^# \{0,1\}//p' "$0"; exit 0 ;;
esac
cd "$dir" 2>/dev/null && [ -f compose.yaml ] || fail "no Vaultwarden in $dir (compose.yaml missing)"
exec 9< "$dir"  # the hourly pass and a person at the console never change Vaultwarden at the same time
flock -n 9 || fail "another valetkey-vault is at work; try again in a minute"
case ${1:-} in
  update) shift; cmd_update "$@" ;;
  rollback) cmd_rollback ;;
  approval) shift; cmd_approval "$@" ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
