#!/usr/bin/env bash
# Start the lab with the monitor and all routers streaming to it. Ctrl-C to stop.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
C=(docker compose -f docker/docker-compose.yml --profile dashboard)
mkdir -p logs
"${C[@]}" down --remove-orphans -t 2 >/dev/null 2>&1 || true
trap '"${C[@]}" down -t 2 >/dev/null 2>&1' EXIT
"${C[@]}" up -d --build
for i in 1 2 3 4 5 6 7 8; do
  host=host-a; [ "$i" -gt 4 ] && host=host-b
  "${C[@]}" exec -d "$host" sh -c "exec python3 -u router/node.py --node R$i --telemetry --state-dir logs > logs/R$i.log 2>&1"
done
"${C[@]}" exec -d host-b sh -c "exec python3 -u endpoints/receiver.py > logs/receiver.log 2>&1"
echo "Dashboard: http://localhost:8080"
"${C[@]}" logs -f monitor
