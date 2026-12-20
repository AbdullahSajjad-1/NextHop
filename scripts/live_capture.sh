#!/usr/bin/env bash
# Watch the lab's traffic live in Wireshark: tcpdump runs inside os-router and
# streams into Wireshark on the Mac. No capture permissions (ChmodBPF) needed,
# and it sees traffic that never touches the Mac's own interfaces.
#
#   ./scripts/live_capture.sh            # subnet1 side of os-router (host-a <-> router)
#   ./scripts/live_capture.sh subnet2    # subnet2 side (router <-> host-b)
#   VIEW=tshark ./scripts/live_capture.sh  # print in the terminal instead
#
# The lab must be running, e.g.  KEEP_UP=1 ./scripts/run_mvp_demo.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIDE="${1:-subnet1}"
VIEW="${VIEW:-wireshark}"
COMPOSE=(docker compose -f "$ROOT/docker/docker-compose.yml")
case "$SIDE" in
  subnet1) MACHINE=host-a ;;
  subnet2) MACHINE=host-b ;;
  *) echo "usage: $0 [subnet1|subnet2]"; exit 1 ;;
esac
if ! "${COMPOSE[@]}" ps --status running -q os-router 2>/dev/null | grep -q .; then
  echo "The lab is not running. Start it with: KEEP_UP=1 ./scripts/run_mvp_demo.sh"
  exit 1
fi
GW=$("${COMPOSE[@]}" exec -T os-router python3 -c 'import json,sys
print(json.load(open("config/topology.json"))["machines"][sys.argv[1]]["gateway"])' "$MACHINE")
IF=$("${COMPOSE[@]}" exec -T os-router sh -c \
  "ip -o -4 addr show | awk -v ip=$GW '{split(\$4,a,\"/\"); if (a[1]==ip) print \$2}'")
echo "Streaming os-router $IF ($SIDE, $GW) -> $VIEW   (Ctrl-C to stop)"

if [ "$VIEW" = tshark ]; then
  TSHARK=$(command -v tshark || echo /Applications/Wireshark.app/Contents/MacOS/tshark)
  STOP=()
  [ -n "${DURATION:-}" ] && STOP=(-a "duration:$DURATION")
  "${COMPOSE[@]}" exec -T os-router tcpdump -i "$IF" -U -s 0 -w - 2>/dev/null | \
    "$TSHARK" -l -n -i - ${STOP[@]+"${STOP[@]}"}
else
  WS=$(command -v wireshark || echo /Applications/Wireshark.app/Contents/MacOS/Wireshark)
  "${COMPOSE[@]}" exec -T os-router tcpdump -i "$IF" -U -s 0 -w - 2>/dev/null | "$WS" -k -i -
fi
