#!/usr/bin/env bash
# Lab 8.1: Harbor Ledger's API with the hybrid group X25519MLKEM768, and X25519 as the fallback.
#
# 1-3. Three clients (openssl s_client, curl, Harbor Ledger's own Python client) and the group each one gets.
# 4-5. The fallback: a client with only X25519 still connects; a client with only P-256 does not.
# 6.   The gotcha: a client that offers X25519MLKEM768 first, to a server still pinned to X25519, gets a
#      HelloRetryRequest (one more round trip). `openssl s_server -groups X25519` stands in for that server.
set -euo pipefail
cd "$(dirname "$0")/../../.."
source labs/s08/common.sh
OUT="$STATE/s08"
mkdir -p "$OUT"
rm -f "$OUT"/hrr*.log "$OUT"/no-hrr*.log

echo "== Harbor Ledger's key-exchange groups (src/harbor_ledger/tls.py)"
grep -n '^KEY_EXCHANGE_GROUPS' src/harbor_ledger/tls.py | sed 's/^/  /'
start_harbor "$OUT/server-8.1.log"

echo
echo "== 1. openssl s_client, with OpenSSL 3.5's default groups"
echo "\$ openssl s_client -connect $HOST:8443 -brief"
s_client 8443

echo
echo "== 2. curl"
echo "\$ curl -v https://$HOST:8443/health"
curl -sv -o /dev/null "${CURL_TLS[@]}" "https://$HOST:8443/health" 2>&1 | grep "SSL connection" | sed 's/^/  /'

echo
echo "== 3. Harbor Ledger's own client (Python, tls.api_client)"
echo "\$ harbor invoice INV-2041"
harbor invoice INV-2041 2>&1 >/dev/null | grep '^TLS' | sed 's/^/  /'

echo
echo "== 4. A client that offers only X25519 (the fallback)"
echo "\$ openssl s_client -connect $HOST:8443 -groups X25519 -brief"
s_client 8443 -groups X25519

echo
echo "== 5. A client that offers only P-256"
echo "\$ openssl s_client -connect $HOST:8443 -groups P-256 -brief"
s_client 8443 -groups P-256 || true

echo
echo "== What the API logged"
grep -E '^\[api\]' "$OUT/server-8.1.log" | grep -v '/invoices' | sed 's/^/  /'

echo
echo "== 6. The gotcha: a server still pinned to X25519 (port 8444, openssl s_server -groups X25519)"
openssl s_server -accept 127.0.0.1:8444 -cert "$STATE/pki/api-server.crt" -key "$STATE/pki/api-server.key" \
  -groups X25519 -www -quiet > "$OUT/pinned-server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/8444) 2>/dev/null && break; sleep 0.1; done

echo "\$ openssl s_client -connect $HOST:8444 -groups X25519MLKEM768:X25519"
capture "$OUT/hrr.pcap" 8444 -- s_client 8444 -groups X25519MLKEM768:X25519 -keylogfile "$OUT/hrr-keys.log"
tls_packets "$OUT/hrr.pcap" "$OUT/hrr-keys.log"
echo
echo "\$ openssl s_client -connect $HOST:8444 -groups '*X25519MLKEM768:*X25519'    (a key share for both)"
capture "$OUT/no-hrr.pcap" 8444 -- s_client 8444 -groups '*X25519MLKEM768:*X25519' -keylogfile "$OUT/no-hrr-keys.log"
tls_packets "$OUT/no-hrr.pcap" "$OUT/no-hrr-keys.log"
echo
echo "Captures: $OUT/hrr.pcap and $OUT/no-hrr.pcap"
