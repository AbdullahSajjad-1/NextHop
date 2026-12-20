#!/usr/bin/env bash
# Distance-vector count-to-infinity demo, with and without poisoned reverse.
#
#   ./scripts/run_count_to_infinity.sh
#
# Runs all 8 routers on this machine (config/topology.local.json, 127.0.0.1),
# lets DV converge, then cuts BOTH cross-subnet links (R3-R6 and R4-R7). The
# two halves can no longer reach each other, so every route across the cut
# must count up to infinity (16) and be withdrawn. Needs python3 3.9+, no Docker.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
CFG=config/topology.local.json
WATCH_PREFIX="${WATCH_PREFIX:-10.200.8.0/24}"

run() {
  local label="$1" out="$2" pr="$3"
  mkdir -p "$out"
  rm -f -- "${out:?}"/*.log "${out:?}"/*.routes.txt
  local pids=()
  for r in R1 R2 R3 R4 R5 R6 R7 R8; do
    python3 -u router/node.py --node "$r" --config "$CFG" --mode dv $pr --state-dir "$out" \
      > "$out/$r.log" 2>&1 &
    pids+=($!)
  done
  sleep 4
  python3 endpoints/sender.py --config "$CFG" --break-link R3 R6 >/dev/null
  python3 endpoints/sender.py --config "$CFG" --break-link R4 R7 >/dev/null
  sleep 6
  kill "${pids[@]}" 2>/dev/null
  wait 2>/dev/null

  local n last hist left
  n=$(grep -h 'ROUTE_UPDATE event=link-down' "$out"/R*.log | wc -l | tr -d ' ')
  last=$(grep -h 'ROUTE_UPDATE event=link-down' "$out"/R*.log | sed -n 's/.*convergence_ms=\([0-9.]*\).*/\1/p' | sort -n | tail -n 1)
  hist=$(awk -v p="$WATCH_PREFIX:" '/ROUTE_UPDATE event=link-down/ {on=1}
           on && index($0, p) { sub(".*" p, ""); printf "%s  ", $0 }' "$out/R1.log")
  left=$(cat "$out"/R[1-4].routes.txt | grep -cE '^10\.200\.[5-8]\.')
  printf "\n%s\n" "$label"
  printf "  route updates after the cut : %s\n" "$n"
  printf "  last update                 : %s ms after the second cut\n" "${last:-?}"
  printf "  R1 route to %s : %s\n" "$WATCH_PREFIX" "${hist:-no change}"
  printf "  host-a routers still holding host-b routes: %s (should be 0)\n" "$left"
}

echo "Distance-vector count-to-infinity (infinity = 16): cut R3-R6 and R4-R7"
run "DV without poisoned reverse" logs/cti_plain ""
run "DV with poisoned reverse" logs/cti_poisoned "--poisoned-reverse"
echo
echo "Each 'a->b' is one routing-table change at R1: next hop/cost before -> after;"
echo "'-' means withdrawn. Full logs: logs/cti_plain/ and logs/cti_poisoned/"
