#!/usr/bin/env bash
# Real Kong + the plugin + the verify sidecar, built from this checkout, blocking on.
# Needs only Docker. Nothing leaves your machine except image and package downloads.
#   ./demo/e2e.sh          run the checks and clean up
#   KEEP=1 ./demo/e2e.sh   leave the stack running
set -euo pipefail
cd "$(dirname "$0")"
export KONG_CONFIG=./kong-enforce.yml

finish() {
  code=$?
  if [ "$code" -ne 0 ]; then docker compose ps -a; docker compose logs --tail 40; fi
  if [ -z "${KEEP:-}" ]; then docker compose --profile tools down -v >/dev/null 2>&1 || true; fi
  exit "$code"
}
trap finish EXIT

docker compose --profile tools down -v >/dev/null 2>&1 || true
docker compose --profile tools build
docker compose up -d --wait
echo
docker compose run --rm -T agent
echo
echo "What Kong logged for the last few:"
docker compose logs --no-log-prefix kong 2>/dev/null | grep -o 'mode=enforce agent=.*, client' | sed 's/, client$//' | tail -5
