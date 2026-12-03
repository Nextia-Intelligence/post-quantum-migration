#!/usr/bin/env bash
# Harbor Ledger, end to end: start both services, use every piece of cryptography once, stop.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE="${HARBOR_STATE:-state}"
S="$HARBOR_STATE"

harbor setup >/dev/null
harbor serve > $S/server.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -s -o /dev/null --cacert $S/pki/api-ca.crt \
  --resolve api.harborledger.example:8443:127.0.0.1 https://api.harborledger.example:8443/health && break; sleep 0.1; done

step() { echo; echo "== $1"; echo "\$ $2"; eval "$2"; }
step "Public API over TLS 1.3, with an ML-DSA-65 session token; the API calls payments over mTLS" "harbor invoice INV-2041"
step "Without a token" "curl -s --cacert $S/pki/api-ca.crt --resolve api.harborledger.example:8443:127.0.0.1 https://api.harborledger.example:8443/invoices/INV-2041"
step "The payments service refuses a client without a certificate" \
  "curl -sS --cacert $S/pki/internal-ca.crt --resolve payments.internal.harborledger.example:9443:127.0.0.1 https://payments.internal.harborledger.example:9443/payments/INV-2041 || true"
step "Release signing (ML-DSA-65, plus a legacy RSA-3072 signature)" "harbor release sign && harbor release verify"
step "Encrypted backup (AES-256-GCM, key wrapped with ML-KEM-768)" 'harbor backup create'
LATEST="$(ls -t "$S"/backups/*.json | head -1)"
step "Restore it" "harbor backup restore $LATEST"
step "Partner webhook (HMAC-SHA256)" "harbor webhook sign --invoice INV-2041"
echo
echo "== Server log"
cat $S/server.log
