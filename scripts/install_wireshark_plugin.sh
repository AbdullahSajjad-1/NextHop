#!/usr/bin/env bash
# Install the P6 dissector as a personal Wireshark plugin (a symlink, so edits apply).
# Afterwards any capture opened in Wireshark decodes P6NET automatically.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TSHARK=$(command -v tshark || echo /Applications/Wireshark.app/Contents/MacOS/tshark)
DIR=""
if [ -x "$TSHARK" ]; then
  DIR=$("$TSHARK" -G folders 2>/dev/null | awk -F'\t' '/^Personal Lua Plugins/ {print $2}')
fi
DIR="${DIR:-$HOME/.local/lib/wireshark/plugins}"
mkdir -p "$DIR"
ln -sf "$ROOT/wireshark/p6net.lua" "$DIR/p6net.lua"
echo "Installed: $DIR/p6net.lua -> $ROOT/wireshark/p6net.lua"
echo "Restart Wireshark if it is open. Remove with: rm \"$DIR/p6net.lua\""
