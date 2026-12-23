#!/usr/bin/env bash
# Start the lab with the monitor and all routers streaming to it. Ctrl-C to stop.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
C=(docker compose -f docker/docker-compose.yml --profile dashboard)
mkdir -p logs
"${C[@]}" down --remove-orphans -t 2 >/dev/null 2>&1 || true
trap '"${C[@]}" down -t 2 >/dev/null 2>&1' EXIT
"${C[@]}" up -d --build
for host in host-a host-b; do
  "${C[@]}" exec -d "$host" sh -c "exec python3 -u deploy/run_host.py $host > logs/$host.log 2>&1"
done
echo "Dashboard: http://localhost:8080"
"${C[@]}" logs -f monitor || true
# The log ends when the monitor stops. The routers do not need it, so the lab stays up.
echo "Monitor stopped, routers still running. Bring it back with: docker start p6-monitor"
while sleep 2; do "${C[@]}" logs -f --tail 0 monitor 2>/dev/null || true; done
