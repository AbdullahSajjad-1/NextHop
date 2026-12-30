#!/usr/bin/env bash
# Send packets, or cut and restore links, in the running Docker lab: runs endpoints/sender.py on host-a.
#
#   ./scripts/send.sh --send "hello"
#   ./scripts/send.sh --break-link R3 R6
#
# Without Docker, run endpoints/sender.py directly with the same options.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec docker compose -f docker/docker-compose.yml exec -T host-a python3 endpoints/sender.py "$@"
