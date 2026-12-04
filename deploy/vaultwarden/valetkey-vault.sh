#!/bin/bash
# valetkey-vault: update the vault's Vaultwarden from the vault machine's own console.
# Usage: valetkey-vault update [VERSION] [-n|--dry-run]
#        valetkey-vault rollback
#
# update    shows the running version and the one it would install (Vaultwarden's newest release,
#           or VERSION) and asks y or n. After y it fetches the image first, so a version that does
#           not exist stops there with nothing touched. Then it stops Vaultwarden, keeps a copy of
#           its data, starts the new version and waits until it answers. If it does not, the copy
#           and the previous version are put back.
# rollback  puts back the data and the version the last update replaced. Whatever was saved to
#           the vault since then is lost, so it asks first.
#
# There is no --yes. Run as root in the vault machine (a Proxmox container: pct enter <id>).
# The copy in before-update/ is as sensitive as the vault's data; the next update replaces it.
set -euo pipefail
dir=${VALETKEY_VAULT_DIR:-/opt/vaultwarden}  # tests point this at a temporary folder
[ -n "${VALETKEY_VAULT_DIR:-}" ] || [ "$(id -u)" = 0 ] || { echo "Run as root." >&2; exit 1; }
keep=$dir/before-update
START_WAIT=${VAULT_START_WAIT:-90}
VERSION='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$'
usage="usage: valetkey-vault update [VERSION] [-n|--dry-run] | rollback"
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
    want=$(curl -fsS --max-time 20 https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest \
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
  [ "$(printf '%s\n%s\n' "$cur" "$want" | sort -V | tail -1)" = "$want" ] \
    || fail "$want is older than $cur; Vaultwarden's data cannot go back a version"
  echo "Review:    https://github.com/dani-garcia/vaultwarden/releases/tag/$want"
  if [ -n "$only" ]; then
    echo "Nothing installed (--dry-run). To install $want: valetkey-vault update $want"
    return 0
  fi
  [ -d data ] || fail "no data folder in $dir"
  ask "Install $want? Vaultwarden stops for about a minute."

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

case ${1:-} in
  -h|--help) sed -n '2,15s/^# \{0,1\}//p' "$0"; exit 0 ;;
esac
cd "$dir" 2>/dev/null && [ -f compose.yaml ] || fail "no Vaultwarden in $dir (compose.yaml missing)"
case ${1:-} in
  update) shift; cmd_update "$@" ;;
  rollback) cmd_rollback ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
