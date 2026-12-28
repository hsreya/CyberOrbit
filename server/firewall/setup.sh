#!/bin/bash
# One-time setup for real blocking. Run it in Ubuntu, from the project folder:
#   sudo bash server/firewall/setup.sh            install
#   sudo bash server/firewall/setup.sh --remove   remove every block and the helper
set -euo pipefail
HELPER=/usr/local/sbin/cyberorbit-firewall
RULE=/etc/sudoers.d/cyberorbit-firewall
FOLDER=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }

if [ "${1:-}" = --remove ]; then
  if [ -x "$HELPER" ]; then "$HELPER" clear; fi
  rm -f "$RULE" "$HELPER"
  echo "Removed. The nftables package was kept."
  exit 0
fi

ANALYST=${SUDO_USER:-}
[[ "$ANALYST" =~ ^[a-z_][a-z0-9_-]*$ && "$ANALYST" != root ]] || { echo "Run this with sudo from your normal Ubuntu user." >&2; exit 1; }

[ -x /usr/sbin/nft ] || { apt-get update && apt-get install -y nftables; }

# Owned by root, so the user who may run it cannot change what it does.
install -o root -g root -m 0755 <(tr -d '\r' < "$FOLDER/cyberorbit-firewall") "$HELPER"

# Allows this one program without a password, nothing else.
NEW=$(mktemp)
trap 'rm -f "$NEW"' EXIT
echo "$ANALYST ALL=(root) NOPASSWD: $HELPER" > "$NEW"
visudo -cf "$NEW"
install -o root -g root -m 0440 "$NEW" "$RULE"

sudo -u "$ANALYST" sudo -n "$HELPER" list
echo "Ready. Nothing is blocked until an analyst approves it in CyberOrbit."
