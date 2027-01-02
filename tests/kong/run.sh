#!/usr/bin/env bash
# Checks that need a real Kong beyond the demo: the plugin's proof code against the
# Python verifier, and one-time use across two nodes.
#   VECTORS=file.json tests/kong/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
vectors=${VECTORS:-tests/vectors/request_proofs.json}
docker run --rm -v "$PWD/kong/agentcert-tag:/opt/kong/plugins/agentcert-tag:ro" \
  -v "$PWD/tests/kong/vectors.lua:/vectors.lua:ro" -v "$(realpath "$vectors"):/vectors.json:ro" \
  --entrypoint resty kong:3.7 -I /opt /vectors.lua /vectors.json

sed -e 's|# public_origin:.*|public_origin: "https://api.example.com"|' \
  -e 's|          min_score: 75|          min_score: 75\n          replay_redis_host: redis|' demo/kong-enforce.yml > demo/.kong-cluster.yml
export KONG_CONFIG=./.kong-cluster.yml
compose="docker compose -f demo/docker-compose.yml -f tests/kong/cluster.yml --profile tools"
trap 'code=$?; [ $code -eq 0 ] || $compose logs --tail 40; $compose down -v >/dev/null 2>&1; rm -f demo/.kong-cluster.yml; exit $code' EXIT
$compose down -v >/dev/null 2>&1 || true
$compose build
$compose up -d --wait redis kong kong-b
$compose run --rm -T agent python /cluster_checks.py
