#!/usr/bin/env bash
# Rehearse the two-laptop network on one machine, with the scripts used on the real one.
#
#   ./deploy/rehearse.sh
#
# One container holds three network namespaces (router, host-a, host-b) plugged into one
# virtual switch, so all three share a wire exactly like machines on one LAN. This is not
# the Docker lab: there the router has a separate cable to every subnet, here it has one
# address per subnet on a single interface. Nothing on this machine's own network changes.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "${1:-}" != inside ]; then
  docker build -q -t p6-mini-internet:latest docker >/dev/null || exit 1
  exec docker run --rm --init --privileged --network none -v "$PWD:/app" -e PYTHONPATH=/app \
    p6-mini-internet:latest bash deploy/rehearse.sh inside
fi

FAILS=0
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $name"; else echo "FAIL  $name"; FAILS=$((FAILS + 1)); fi; }
on() { ip netns exec "$@"; }
LOGS=/tmp/logs
SEND=(python3 endpoints/sender.py)

# ---- the wire: one switch, three machines, and each machine's normal LAN address
ip link add lan type bridge && ip link set lan up
i=10
for m in router host-a host-b; do
  ip netns add "$m"
  ip link add "v-$m" type veth peer name eth0 netns "$m"
  ip link set "v-$m" master lan up
  on "$m" ip link set lo up
  on "$m" ip link set eth0 up
  on "$m" ip addr add "192.168.50.$i/24" dev eth0
  on "$m" ip route add default via 192.168.50.1
  i=$((i + 1))
done

echo "== set up the three machines"
on router python3 deploy/netsetup.py up router || exit 1
on host-a python3 deploy/netsetup.py up host-a monitor || exit 1
on host-b python3 deploy/netsetup.py up host-b || exit 1

echo "== routing between the subnets"
check "host-a reaches host-b through the router" on host-a python3 deploy/netsetup.py check host-a
check "host-b reaches host-a through the router" on host-b python3 deploy/netsetup.py check host-b
on host-a ping -c 3 -i 0.2 10.1.7.66 >/dev/null 2>&1
check "no ICMP redirect taught host-a to skip the router" \
  sh -c "ip netns exec host-a ip route get 10.1.7.66 | grep -q 'via 10.1.7.1 '"

echo "== NextHop on both hosts"
on host-a python3 deploy/run_host.py host-a --monitor --logs "$LOGS" & A=$!
on host-b python3 deploy/run_host.py host-b --logs "$LOGS" & B=$!
all_connected() { on host-a python3 -c '
import json, urllib.request
stream = urllib.request.urlopen("http://127.0.0.1:8080/events", timeout=3)
routers = json.loads(next(l for l in stream if l.startswith(b"data: "))[6:])["routers"]
assert sum(r["connected"] and len(r["routes"]) >= 8 for r in routers.values()) == 8'; }
for _ in $(seq 30); do all_connected 2>/dev/null && break; sleep 0.5; done
check "the dashboard hears all 8 routers" all_connected
check "R1 to R8 takes R1, R3, R6, R8" sh -c "ip netns exec host-a ${SEND[*]} --send hello | grep -q '^PATH: R1 -> R3 -> R6 -> R8'"
check "after a cut it takes R1, R4, R7, R8" sh -c "ip netns exec host-a ${SEND[*]} --break-link R3 R6 && sleep 0.5 &&
  ip netns exec host-a ${SEND[*]} --send hello | grep -q '^PATH: R1 -> R4 -> R7 -> R8'"
head -c 100000 /dev/urandom > /tmp/sample.bin
check "a file arrives intact with 5% loss at the router" sh -c "ip netns exec router tc qdisc add dev eth0 root netem loss 5% &&
  ip netns exec host-a ${SEND[*]} --send-file /tmp/sample.bin --timeout 0.3 && cmp /tmp/sample.bin received/sample.bin"
rm -f received/sample.bin

echo "== undo"
kill "$A" "$B"; wait "$A" "$B" 2>/dev/null
on host-a python3 deploy/netsetup.py down host-a monitor >/dev/null
on host-b python3 deploy/netsetup.py down host-b >/dev/null
on router python3 deploy/netsetup.py down router >/dev/null
for m in router host-a host-b; do
  check "$m has only its normal address again" sh -c "! ip netns exec $m ip -4 addr | grep -q 'inet 10\\.1\\.7\\.'"
done
echo; [ "$FAILS" = 0 ] && echo "all checks passed" || echo "$FAILS checks failed"
[ "$FAILS" = 0 ]
