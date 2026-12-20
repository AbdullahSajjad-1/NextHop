#!/usr/bin/env bash
# Open a capture in Wireshark with the P6 dissector, from any directory.
#   ./scripts/open_capture.sh                      # captures/p6_mvp.pcapng
#   ./scripts/open_capture.sh path/to/other.pcapng
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILE="${1:-$ROOT/captures/p6_mvp.pcapng}"
if [ ! -f "$FILE" ]; then
  echo "No such capture: $FILE (run ./scripts/run_mvp_demo.sh first)"
  exit 1
fi
ABS="$(cd "$(dirname "$FILE")" && pwd)/$(basename "$FILE")"
if [ -e "$HOME/.local/lib/wireshark/plugins/p6net.lua" ]; then
  open -a Wireshark "$ABS"                      # plugin installed: decodes P6 automatically
else
  open -n -a Wireshark --args -X "lua_script:$ROOT/wireshark/p6net.lua" "$ABS"
fi
