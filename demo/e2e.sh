#!/usr/bin/env bash
# Real Kong + the plugin + the verify sidecar, built from this checkout, blocking on.
# Needs Docker, openssl, python3 and curl. Nothing leaves your machine except image pulls.
#   ./demo/e2e.sh          run the checks and clean up
#   KEEP=1 ./demo/e2e.sh   leave the stack running
set -euo pipefail
cd "$(dirname "$0")"
export KONG_CONFIG=./kong-enforce.yml

CA=http://localhost:9000
KONG=http://localhost:8000
AGENT=ans://example/demo-agent/production
tmp=$(mktemp -d)
failed=0

finish() {
  code=$?
  if [ "$code" -ne 0 ]; then docker compose ps -a; docker compose logs --tail 30; fi
  if [ -z "${KEEP:-}" ]; then docker compose down -v >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
  exit "$code"
}
trap finish EXIT

new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }

# issue KEY OUT: send a CSR to the local CA. The private key stays here.
issue() {
  openssl req -new -key "$1" -subj "/CN=agent" -out "$tmp/csr.pem" 2>/dev/null
  python3 -c 'import json,sys; print(json.dumps({"agent_uri": sys.argv[1], "initial_score": 87, "csr_pem": open(sys.argv[2]).read()}))' \
    "$AGENT" "$tmp/csr.pem" |
    curl -fsS "$CA/v1/agentcert/issue/" -H 'Content-Type: application/json' -d @- >"$2"
}

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }
token() { field "$1" cert_pem | base64 | tr -d '\n'; }

# proof KEY IAT EXP: sign {sub, iat, exp} with the key, then base64url the pair.
proof() {
  printf '{"exp":%s,"iat":%s,"sub":"%s"}' "$3" "$2" "$AGENT" >"$tmp/payload"
  openssl dgst -sha256 -sign "$1" -out "$tmp/sig" "$tmp/payload"
  python3 -c '
import base64, json, sys
payload, sig = (open(p, "rb").read() for p in sys.argv[1:])
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
print(b64u(json.dumps({"payload": b64u(payload), "sig": base64.b64encode(sig).decode()}).encode()))
' "$tmp/payload" "$tmp/sig"
}

# check NAME HTTP_CODE TEXT_IN_BODY [curl args]
check() {
  name=$1 want=$2 text=$3; shift 3
  code=$(curl -s -o "$tmp/body" -w '%{http_code}' "$KONG/" "$@")
  if [ "$code" = "$want" ] && grep -q "$text" "$tmp/body"; then mark=PASS; else mark=FAIL; failed=1; fi
  printf '%s  %-34s %s  %s\n' "$mark" "$name" "$code" "$text"
  if [ "$mark" = FAIL ]; then cat "$tmp/body"; echo; fi
}

echo "Building and starting Kong, the sidecar, a local CA and an echo upstream..."
docker compose down -v >/dev/null 2>&1 || true
docker compose up --build -d --wait

new_key "$tmp/agent.key"; issue "$tmp/agent.key" "$tmp/agent.json"
new_key "$tmp/other.key"
issue "$tmp/agent.key" "$tmp/revoked.json"
curl -fsS "$CA/v1/agentcert/revoke/" -d "{\"serial_hex\":\"$(field "$tmp/revoked.json" serial_hex)\"}" >/dev/null

now=$(date +%s)
cert=$(token "$tmp/agent.json")
good=$(proof "$tmp/agent.key" "$now" $((now + 120)))

echo
check "certificate + valid proof"        200 '"x-agentcert-status": "VERIFIED"' -H "X-AgentCert-Token: $cert" -H "X-AgentCert-Proof: $good"
check "no certificate"                   403 UNVERIFIED
check "copied certificate, no proof"     403 UNVERIFIED -H "X-AgentCert-Token: $cert"
check "copied certificate, other key"    403 UNVERIFIED -H "X-AgentCert-Token: $cert" -H "X-AgentCert-Proof: $(proof "$tmp/other.key" "$now" $((now + 120)))"
check "right key, expired proof"         403 UNVERIFIED -H "X-AgentCert-Token: $cert" -H "X-AgentCert-Proof: $(proof "$tmp/agent.key" $((now - 130)) $((now - 10)))"
check "revoked certificate"              403 REVOKED    -H "X-AgentCert-Token: $(token "$tmp/revoked.json")" -H "X-AgentCert-Proof: $good"
echo
docker compose logs --no-log-prefix kong 2>/dev/null | grep -o 'mode=enforce agent=.* tier=[A-Za-z]*' || true
exit "$failed"
