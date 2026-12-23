#!/usr/bin/env bash
# P6 Mini Internet: one-command MVP demo.
#
#   ./scripts/run_mvp_demo.sh                  # link-state (Dijkstra)
#   MODE=dv ./scripts/run_mvp_demo.sh          # distance-vector (Bellman-Ford)
#   MODE=dv POISON=1 ./scripts/run_mvp_demo.sh # distance-vector + poisoned reverse
#   KEEP_UP=1 ./scripts/run_mvp_demo.sh        # leave the lab running afterwards
#
# Needs only Docker Desktop (or OrbStack) on the Mac: Python, tcpdump and
# traceroute all run inside the containers. Leaves behind:
#   captures/p6_mvp.pcapng   both os-router interfaces, open it in Wireshark
#   logs/                    one log per router, the receiver log, routing tables
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

MODE="${MODE:-ls}"
POISON="${POISON:-0}"
KEEP_UP="${KEEP_UP:-0}"
BREAK_A="${BREAK_A:-R3}"
BREAK_B="${BREAK_B:-R6}"
EXPECT_PRIMARY="${EXPECT_PRIMARY:-R1 -> R3 -> R6 -> R8}"
EXPECT_BACKUP="${EXPECT_BACKUP:-R1 -> R4 -> R7 -> R8}"
CONFIG="config/topology.json"
COMPOSE=(docker compose -f docker/docker-compose.yml)

if [ -t 1 ]; then
  B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; C=$'\033[36m'; N=$'\033[0m'
else
  B=""; G=""; R=""; Y=""; C=""; N=""
fi

PASSES=0
FAILS=0
SUMMARY=""
step()   { printf "\n%s━━ [%s] %s%s\n" "$B" "$1" "$2" "$N"; }
info()   { printf "  %s\n" "$*"; }
indent() { sed 's/^/    /'; }
pass()   { PASSES=$((PASSES + 1)); SUMMARY="${SUMMARY}  ${G}PASS${N}  $1"$'\n'; printf "  %s✔ PASS%s %s\n" "$G" "$N" "$1"; }
fail()   { FAILS=$((FAILS + 1)); SUMMARY="${SUMMARY}  ${R}FAIL${N}  $1"$'\n'; printf "  %s✘ FAIL%s %s\n" "$R" "$N" "$1"; }
check()  { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi; }

dx()  { "${COMPOSE[@]}" exec -T "$@"; }            # run in a container, wait for it
dxd() { "${COMPOSE[@]}" exec -d "$@"; }            # run in a container, detached
cfg() { dx host-a python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."):
    d = d[k]
print(d)' "$CONFIG" "$1"; }

TCPDUMP_RUNNING=0
cleanup() {
  if [ "$TCPDUMP_RUNNING" = 1 ]; then
    dx os-router pkill -INT tcpdump >/dev/null 2>&1
  fi
  if [ "$KEEP_UP" = 1 ]; then
    printf "\n%sKEEP_UP=1: lab left running. Stop it with: docker compose -f docker/docker-compose.yml down%s\n" "$Y" "$N"
  else
    printf "\n%sTearing down containers...%s\n" "$C" "$N"
    "${COMPOSE[@]}" --profile dashboard down --remove-orphans -t 2 >/dev/null 2>&1
  fi
}

# ------------------------------------------------------------------ preflight
printf "%sP6 Mini Internet MVP demo%s  mode=%s%s  (%s)\n" "$B" "$N" "$MODE" \
  "$([ "$POISON" = 1 ] && echo ' +poisoned-reverse')" "$(date '+%Y-%m-%d %H:%M:%S')"
if ! docker info >/dev/null 2>&1; then
  echo "${R}Docker is not running.${N} Start Docker Desktop (or OrbStack) and try again."
  exit 1
fi
case "$MODE" in ls|dv) ;; *) echo "MODE must be ls or dv"; exit 1 ;; esac
PR_FLAG=""
[ "$POISON" = 1 ] && PR_FLAG="--poisoned-reverse"
# Containers log in the Mac's time zone so timestamps line up with Wireshark.
if [ -z "${TZ:-}" ] && [ -L /etc/localtime ]; then
  TZ=$(readlink /etc/localtime | sed 's#.*zoneinfo/##')
fi
export TZ="${TZ:-UTC}"

mkdir -p logs captures
rm -f -- "${ROOT:?}"/logs/*.log "${ROOT:?}"/logs/*.routes.txt "${ROOT:?}"/captures/p6_mvp.pcapng \
  "${ROOT:?}"/captures/os-router_*.pcap "${ROOT:?}"/captures/tcpdump_*.log
"${COMPOSE[@]}" --profile dashboard down --remove-orphans -t 2 >/dev/null 2>&1
trap cleanup EXIT

# ------------------------------------------------------------------ 1. lab up
step 1 "Start os-router, host-a, host-b (docker compose)"
"${COMPOSE[@]}" up -d --build 2>&1 | tail -n 6 | indent
RUNNING=$("${COMPOSE[@]}" ps --status running -q | wc -l | tr -d ' ')
check "3 containers running ($RUNNING/3)" test "$RUNNING" = 3
[ "$RUNNING" = 3 ] || { echo "${R}Lab did not start; see docker compose logs.${N}"; exit 1; }

HOST_A_IP=$(cfg machines.host-a.ip)
HOST_B_IP=$(cfg machines.host-b.ip)
GW_A=$(cfg machines.host-a.gateway)
GW_B=$(cfg machines.host-b.gateway)
SENDER_M=$(cfg endpoints.sender.machine)
RECEIVER_M=$(cfg endpoints.receiver.machine)
RECEIVER_R=$(cfg endpoints.receiver.router)
RECEIVER_PREFIX=$(cfg "routers.$RECEIVER_R.prefix")
SENDER_R=$(cfg endpoints.sender.router)

# ------------------------------------------------- 2. OS-level routing proof
step 2 "OS-level routing across two subnets"
for c in os-router host-a host-b; do
  info "${C}$c: ip -4 addr / ip route${N}"
  dx "$c" sh -c "ip -o -4 addr show | awk '\$2!=\"lo\"{print \$2, \$4}'; ip route" | indent
done
info "${C}os-router: net.ipv4.ip_forward = $(dx os-router cat /proc/sys/net/ipv4/ip_forward | tr -d '\r')${N}"
info "${C}host-a: traceroute -n $HOST_B_IP${N}"
TR=$(dx host-a traceroute -n -m 5 -w 1 -q 1 "$HOST_B_IP" 2>&1)
echo "$TR" | indent
HOP1=$(echo "$TR" | awk '$1=="1"{print $2}')
HOP2=$(echo "$TR" | awk '$1=="2"{print $2}')
check "traceroute hop 1 = $GW_A (os-router)  [got ${HOP1:-none}]" test "$HOP1" = "$GW_A"
check "traceroute hop 2 = $HOST_B_IP (host-b)  [got ${HOP2:-none}]" test "$HOP2" = "$HOST_B_IP"
check "host-a pings host-b through os-router" dx host-a ping -c 1 -W 2 "$HOST_B_IP"

# ------------------------------------------------------ 3. ARP flush + capture
step 3 "Flush ARP caches, start tcpdump on both os-router interfaces"
for c in host-a host-b os-router; do dx "$c" ip neigh flush all; done
info "ARP caches flushed on host-a, host-b, os-router"
IF1=$(dx os-router sh -c "ip -o -4 addr show | awk '{split(\$4,a,\"/\"); if (a[1]==\"$GW_A\") print \$2}'" | tr -d '\r')
IF2=$(dx os-router sh -c "ip -o -4 addr show | awk '{split(\$4,a,\"/\"); if (a[1]==\"$GW_B\") print \$2}'" | tr -d '\r')
info "os-router interfaces: $IF1 = subnet1 ($GW_A), $IF2 = subnet2 ($GW_B)"
dxd os-router sh -c "tcpdump -i $IF1 -U -w /captures/os-router_subnet1.pcap 2>/captures/tcpdump_subnet1.log"
dxd os-router sh -c "tcpdump -i $IF2 -U -w /captures/os-router_subnet2.pcap 2>/captures/tcpdump_subnet2.log"
TCPDUMP_RUNNING=1
sleep 1
NTCP=$(dx os-router pgrep -c tcpdump | tr -d '\r')
check "tcpdump running on both interfaces ($NTCP/2)" test "$NTCP" = 2

# ------------------------------------------------------ 4. overlay routers up
step 4 "Start R1-R8 (mode=$MODE) and the receiver, wait for convergence"
ROUTERS=$(dx host-a python3 -c 'import json,sys
t = json.load(open(sys.argv[1]))
for rid, r in t["routers"].items(): print(rid, r["machine"])' "$CONFIG" | tr -d '\r')
while read -r rid machine; do
  [ -n "$rid" ] || continue
  dxd "$machine" sh -c "python3 -u router/node.py --node $rid --config $CONFIG --mode $MODE $PR_FLAG --state-dir logs > logs/$rid.log 2>&1"
  info "started $rid on $machine"
done <<EOF
$ROUTERS
EOF
dxd "$RECEIVER_M" sh -c "python3 -u endpoints/receiver.py --config $CONFIG > logs/receiver.log 2>&1"
info "started receiver on $RECEIVER_M"
sleep 4
for _ in 1 2 3 4 5 6 7 8; do
  grep -q "^${RECEIVER_PREFIX//./\\.} " "logs/$SENDER_R.routes.txt" 2>/dev/null && break
  sleep 1
done
NPROC=0
for m in $(echo "$ROUTERS" | awk '{print $2}' | sort -u); do
  n=$(dx "$m" pgrep -fc "router/node.py" | tr -d '\r')
  NPROC=$((NPROC + n))
done
check "8 router processes running ($NPROC/8)" test "$NPROC" = 8
info "${C}$SENDER_R routing table:${N}"
indent < "logs/$SENDER_R.routes.txt"
check "$SENDER_R has a route to $RECEIVER_PREFIX" grep -q "^${RECEIVER_PREFIX//./\\.} " "logs/$SENDER_R.routes.txt"

sx() { dx "$SENDER_M" python3 endpoints/sender.py --config "$CONFIG" "$@"; }

# ------------------------------------------------------------ 5. data + trace
step 5 "Send MVP_TEST_1 and run the overlay traceroute"
OUT=$(sx --send "MVP_TEST_1" 2>&1)
echo "$OUT" | indent
PATH1=$(echo "$OUT" | sed -n 's/^PATH: //p' | tr -d '\r')
check "MVP_TEST_1 delivered and ACKed" grep -q "^ACK for" <<<"$OUT"
check "primary path is $EXPECT_PRIMARY  [got ${PATH1:-none}]" test "$PATH1" = "$EXPECT_PRIMARY"
OUT=$(sx --traceroute 2>&1)
echo "$OUT" | indent
TRACE_HOPS=$(echo "$OUT" | awk '/^HOP/ && $3 ~ /^R[0-9]+$/ {printf "%s%s", sep, $3; sep=" -> "}')
check "traceroute hops are $EXPECT_PRIMARY  [got ${TRACE_HOPS:-none}]" test "$TRACE_HOPS" = "$EXPECT_PRIMARY"
check "traceroute reached the destination" grep -q "(destination)" <<<"$OUT"

# --------------------------------------------------------- 6. link failure
step 6 "Break link $BREAK_A <-> $BREAK_B, measure reconvergence, resend"
OUT=$(sx --break-link "$BREAK_A" "$BREAK_B" 2>&1)
echo "$OUT" | indent
EVENT=$(echo "$OUT" | sed -n 's/.*event=\([^ ]*\).*/\1/p' | head -n 1 | tr -d '\r')
check "both routers confirmed the link-down command" test "$(grep -c 'confirmed (applied=True)' <<<"$OUT")" = 2
sleep 2
info "${C}ROUTE_UPDATE lines for event $EVENT:${N}"
grep -h "ROUTE_UPDATE event=$EVENT" logs/R*.log | sort | indent
CONV=$(grep -h "ROUTE_UPDATE event=$EVENT" logs/R*.log | sed -n 's/.*convergence_ms=\([0-9.]*\).*/\1/p' | sort -n | tail -n 1)
NUPD=$(grep -l "ROUTE_UPDATE event=$EVENT" logs/R*.log 2>/dev/null | wc -l | tr -d ' ')
info "${B}network-wide reconvergence: ${CONV:-?} ms (last router to update; $NUPD routers changed tables)${N}"
check "reconvergence measured and sub-second (${CONV:-?} ms)" awk -v c="${CONV:-}" 'BEGIN{exit !(c != "" && c+0 < 1000)}'
info "${C}$SENDER_R routing table after the failure:${N}"
indent < "logs/$SENDER_R.routes.txt"
OUT=$(sx --send "MVP_TEST_2" 2>&1)
echo "$OUT" | indent
PATH2=$(echo "$OUT" | sed -n 's/^PATH: //p' | tr -d '\r')
check "MVP_TEST_2 delivered and ACKed" grep -q "^ACK for" <<<"$OUT"
check "rerouted path is $EXPECT_BACKUP  [got ${PATH2:-none}]" test "$PATH2" = "$EXPECT_BACKUP"

# ---------------------------------------------------------- 7. HMAC tamper
step 7 "Send a frame with a forged HMAC"
OUT=$(sx --send-tampered "EVIL_PAYLOAD" 2>&1)
echo "$OUT" | indent
sleep 0.5
grep -h "SECURITY" "logs/$SENDER_R.log" | indent
check "tampered frame got no ACK" grep -q "TAMPER_RESULT: dropped" <<<"$OUT"
check "$SENDER_R logged a SECURITY WARNING for the bad HMAC" grep -q "SECURITY WARNING.*HMAC verification failed" "logs/$SENDER_R.log"

# --------------------------------------------- 8. capture, tests, teardown
step 8 "Stop tcpdump, build captures/p6_mvp.pcapng, run unit tests"
dx os-router pkill -INT tcpdump >/dev/null 2>&1
TCPDUMP_RUNNING=0
sleep 1
cat captures/tcpdump_subnet*.log 2>/dev/null | grep -i "packets captured" | indent
dx os-router python3 scripts/pcap_merge.py /captures/p6_mvp.pcapng \
  "/captures/os-router_subnet1.pcap:os-router $IF1 (subnet1 $GW_A)" \
  "/captures/os-router_subnet2.pcap:os-router $IF2 (subnet2 $GW_B)" | indent
SIZE=$(wc -c < captures/p6_mvp.pcapng 2>/dev/null | tr -d ' ')
check "captures/p6_mvp.pcapng is non-empty (${SIZE:-0} bytes)" test "${SIZE:-0}" -gt 1000

TSHARK=""
if command -v tshark >/dev/null 2>&1; then TSHARK=$(command -v tshark)
elif [ -x /Applications/Wireshark.app/Contents/MacOS/tshark ]; then TSHARK=/Applications/Wireshark.app/Contents/MacOS/tshark
fi
if [ -n "$TSHARK" ]; then
  TS=("$TSHARK" -n -r captures/p6_mvp.pcapng -X "lua_script:$ROOT/wireshark/p6net.lua")
  info "${C}tshark: frames per protocol / P6 message type${N}"
  NARP=$("${TS[@]}" -Y arp 2>/dev/null | wc -l | tr -d ' ')
  NICMP=$("${TS[@]}" -Y icmp 2>/dev/null | wc -l | tr -d ' ')
  info "    ARP: $NARP   ICMP: $NICMP"
  "${TS[@]}" -Y 'p6net && !icmp' -T fields -e _ws.col.info 2>/dev/null | awk '{print $1}' | sort | uniq -c | \
    awk '{printf "    P6 %-20s %s\n", $2, $1}'
  info "    (ICMP frames are port-unreachables for early HELLOs sent before the far-side routers were up)"
  info "${C}tshark: one DATA frame on each side of os-router (note the MAC rewrite and IP TTL-1)${N}"
  info "    interface                            eth.src            eth.dst            ip.src    ip.dst     ip.ttl p6.ttl"
  "${TS[@]}" -Y 'p6net.type == 4 && !icmp' -T fields -E separator=, \
    -e frame.interface_name -e eth.src -e eth.dst -e ip.src -e ip.dst -e ip.ttl -e p6net.ttl 2>/dev/null | \
    head -n 2 | sed 's/\\ / /g' | awk -F, '{printf "    %-36s %s  %s  %s  %s  %-6s %s\n", $1, $2, $3, $4, $5, $6, $7}'
  check "capture contains the ARP request/reply" test "${NARP:-0}" -ge 2
  NP6=$("${TS[@]}" -Y 'p6net && !icmp' 2>/dev/null | wc -l | tr -d ' ')
  check "capture contains P6NET frames ($NP6)" test "${NP6:-0}" -gt 0
else
  info "${Y}tshark not found; skipping capture analysis (open the file in Wireshark instead)${N}"
fi

info "${C}unit tests (python3 -m unittest, inside host-a):${N}"
TEST_OUT=$(dx host-a python3 -m unittest discover -s tests -t . 2>&1)
TEST_RC=$?
echo "$TEST_OUT" | tail -n 4 | indent
check "unit tests pass" test "$TEST_RC" = 0

# ------------------------------------------------------------------ summary
printf "\n%s━━ Summary%s\n%s" "$B" "$N" "$SUMMARY"
printf "\n  %s%d passed%s, %s%d failed%s\n" "$G" "$PASSES" "$N" "$([ "$FAILS" -gt 0 ] && echo "$R" || echo "$G")" "$FAILS" "$N"
printf "\n  Artifacts:\n    captures/p6_mvp.pcapng   (Wireshark; filter: arp or p6net or icmp)\n    logs/                    (R1-R8, receiver, *.routes.txt)\n"
printf "  Decode P6 headers in Wireshark:\n    open -a Wireshark --args -X lua_script:%s/wireshark/p6net.lua %s/captures/p6_mvp.pcapng\n" "$ROOT" "$ROOT"
[ "$FAILS" -eq 0 ]
