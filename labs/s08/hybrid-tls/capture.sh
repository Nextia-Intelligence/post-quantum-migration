#!/usr/bin/env bash
# Lab 8.2: capture the hybrid handshake and read it, the same way as lab 3.6.
#
# The same request as lab 3.6, but curl uses OpenSSL 3.5's default groups instead of `--curves X25519`.
# Files for Wireshark: state/captures/hybrid.pcap and state/captures/hybrid-keys.log (test data only).
set -euo pipefail
cd "$(dirname "$0")/../../.."
source labs/s08/common.sh
OUT="$STATE/captures"
mkdir -p "$OUT"
rm -f "$OUT/hybrid.pcap" "$OUT/hybrid-keys.log"

start_harbor "$OUT/server-8.2.log"
request() {
  echo "\$ curl https://$HOST:8443/health"
  SSLKEYLOGFILE="$OUT/hybrid-keys.log" curl -sS "${CURL_TLS[@]}" "https://$HOST:8443/health"
}
capture "$OUT/hybrid.pcap" 8443 -- request

echo
echo "== Packets"
tshark -r "$OUT/hybrid.pcap" -o "tls.keylog_file:$OUT/hybrid-keys.log" 2>/dev/null
echo
echo "== The handshake, message by message"
python3 labs/s03/tls-handshake/read_handshake.py "$OUT/hybrid.pcap" "$OUT/hybrid-keys.log"
echo
echo "== Key shares, compared with lab 3.6 (RFC 10024 section 4: ML-KEM part first, then X25519)"
python3 labs/s08/hybrid-tls/key_shares.py "$OUT/hybrid.pcap"
echo
echo "Capture: $OUT/hybrid.pcap   Key log: $OUT/hybrid-keys.log"
