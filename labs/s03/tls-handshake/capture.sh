#!/usr/bin/env bash
# Lab 3.6: capture a TLS 1.3 handshake with Harbor Ledger's public API, then read it.
#
# 1. Start Harbor Ledger.  2. Record the loopback traffic on port 8443 with tcpdump.
# 3. Make one HTTPS request with curl, which writes the session keys to a key log file.
# 4. Decode the capture with tshark (the key log lets it decrypt the encrypted handshake messages).
#
# Files (open them in Wireshark too): state/captures/handshake.pcap and state/captures/keys.log
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
STATE="${HARBOR_STATE:-state}"

OUT="$STATE/captures"
mkdir -p "$OUT"
rm -f "$OUT/handshake.pcap" "$OUT/keys.log"
CURL_TLS=(--cacert "$STATE/pki/api-ca.crt" --resolve api.harborledger.example:8443:127.0.0.1)
# The client offers only X25519, like most clients before 2024. (Section 8 removes this.)
CURVES="${CLIENT_GROUPS:-X25519}"

harbor setup >/dev/null
harbor serve > "$OUT/server.log" 2>&1 &
SERVER=$!
TCPDUMP=""
trap 'kill $SERVER $TCPDUMP 2>/dev/null || true' EXIT
for _ in $(seq 50); do
  curl -s -o /dev/null "${CURL_TLS[@]}" https://api.harborledger.example:8443/health && break
  sleep 0.1
done

tcpdump -i "${CAPTURE_IFACE:-lo}" -U -w "$OUT/handshake.pcap" "tcp port 8443" 2>/dev/null &
TCPDUMP=$!
sleep 1

echo "\$ curl --curves $CURVES https://api.harborledger.example:8443/health"
SSLKEYLOGFILE="$OUT/keys.log" curl -sS --curves "$CURVES" "${CURL_TLS[@]}" https://api.harborledger.example:8443/health
sleep 1
kill "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
TCPDUMP=""

echo
echo "== Packets"
tshark -r "$OUT/handshake.pcap" -o "tls.keylog_file:$OUT/keys.log" 2>/dev/null
echo
echo "== The handshake, message by message"
python3 labs/s03/tls-handshake/read_handshake.py "$OUT/handshake.pcap" "$OUT/keys.log"
echo
echo "Capture: $OUT/handshake.pcap   Key log: $OUT/keys.log"
