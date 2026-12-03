#!/usr/bin/env bash
# Lab 9.8: put Harbor Ledger behind a hybrid-TLS proxy, then move one service-to-service call to hybrid mTLS.
#
# Runs on your machine (it starts containers, so it needs Docker; there is no LOCAL=1 version):
#   pod "harbor"  the lab image running Harbor Ledger pinned to X25519 (legacy_backend.py), and nginx sharing its
#                 network namespace, like a sidecar: nginx reaches the backend on 127.0.0.1
#   clients       short-lived lab containers on the same Docker network, like other pods
# Every command that matters is printed before its output. Everything is removed at the end.
set -eu   # no pipefail: the greps below stop reading early on purpose
cd "$(dirname "$0")/../../.."

IMAGE="${IMAGE:-post-quantum-lab:1}"
# nginx 1.31.10, official image on Alpine (its OpenSSL is 3.5); pinned by digest, see VERSIONS.md
PROXY_IMAGE="${PROXY_IMAGE:-nginx:1.31.10-alpine@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae}"
NET=pq-s09
APP=pq-s09-harbor
PROXY=pq-s09-proxy
CONF=/lab/labs/s09/proxy/nginx.conf
OUT=state/lab-9.8

cleanup() {
  docker rm -f "$APP" "$PROXY" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

section() { echo; echo "== $1"; }
show() { echo "\$ $1"; }
# A client in another container on the network (another pod).
client() { docker run --rm --network "$NET" -v "$PWD":/lab -w /lab "$IMAGE" bash -c "$1"; }
# A command inside Harbor Ledger's pod.
inpod() { docker exec "$APP" bash -c "$1"; }
group_of() { grep -m1 -E "Negotiated TLS1.3 group|Peer Temp Key" | sed 's/^ *//'; }

docker network create "$NET" >/dev/null
mkdir -p "$OUT"
docker run --rm -v "$PWD":/lab -w /lab "$IMAGE" bin/harbor setup >/dev/null

section "1. The proxy image: nginx and the TLS library it was built with"
show "nginx -V"
docker run --rm --entrypoint nginx "$PROXY_IMAGE" -V 2>&1 | grep -E "^nginx version|built with OpenSSL"
show "apk info -v | grep libssl   (the OpenSSL library package nginx loads at run time)"
docker run --rm --entrypoint sh "$PROXY_IMAGE" -c 'apk info -v 2>/dev/null | grep "^libssl"'

section "2. Start Harbor Ledger (not changed: pinned to X25519) and nginx next to it"
docker run -d --name "$APP" --network "$NET" \
  --network-alias api.harborledger.example --network-alias payments.internal.harborledger.example \
  -v "$PWD":/lab -w /lab "$IMAGE" python3 labs/s09/proxy/legacy_backend.py >/dev/null
for _ in $(seq 50); do
  inpod "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", 9443), 1); socket.create_connection((\"127.0.0.1\", 8443), 1)'" 2>/dev/null && break
  sleep 0.2
done
show "nginx -t -c labs/s09/proxy/nginx.conf"
docker run --rm --entrypoint nginx -v "$PWD":/lab:ro "$PROXY_IMAGE" -t -c "$CONF" 2>&1 | sed 's/^nginx: //'
docker run -d --name "$PROXY" --network "container:$APP" -v "$PWD":/lab:ro --entrypoint nginx "$PROXY_IMAGE" \
  -c "$CONF" -g "daemon off;" >/dev/null
for _ in $(seq 50); do
  inpod "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", 8444), 1)'" 2>/dev/null && break
  sleep 0.2
done

# Record every hop inside the pod while the clients run: client -> nginx (8444, 9444), nginx -> backend (8443, 9443).
inpod "tcpdump -i any -U -w /lab/$OUT/hops.pcap 'tcp port 8443 or tcp port 8444 or tcp port 9443 or tcp port 9444' >/dev/null 2>&1 &"
sleep 1

section "3. Harbor Ledger's API as it is, inside the pod (OpenSSL 3.5 client, default groups)"
show "openssl s_client -connect 127.0.0.1:8443"
inpod "openssl s_client -connect 127.0.0.1:8443 -servername api.harborledger.example -CAfile state/pki/api-ca.crt </dev/null 2>&1" | group_of

section "4. Through the proxy, from another container: a modern client (OpenSSL 3.5 defaults)"
show "openssl s_client -connect api.harborledger.example:8444"
client "openssl s_client -connect api.harborledger.example:8444 -CAfile state/pki/api-ca.crt </dev/null 2>&1" | group_of
show "curl -v https://api.harborledger.example:8444/invoices/INV-2041  (with a session token)"
client 'T=$(harbor token issue ana.costa@harborledger.example) && curl -sS -v --cacert state/pki/api-ca.crt \
  -H "Authorization: Bearer $T" https://api.harborledger.example:8444/invoices/INV-2041 2>&1' \
  | grep -E '^\* SSL connection using|^< HTTP/|"id"|"status"|"amount"' | head -6
show "an older client that offers only X25519: curl -v --curves X25519 https://api.harborledger.example:8444/health"
client 'curl -sS -v --curves X25519 --cacert state/pki/api-ca.crt https://api.harborledger.example:8444/health 2>&1' \
  | grep -E '^\* SSL connection using|^< HTTP/'

section "5. Service to service: the payments service behind the proxy, hybrid mTLS"
show "curl -v --cert api-client.crt --key api-client.key https://payments.internal.harborledger.example:9444/payments/INV-2041"
mtls=$(client 'curl -sS -v --cacert state/pki/internal-ca.crt --cert state/pki/api-client.crt --key state/pki/api-client.key \
  https://payments.internal.harborledger.example:9444/payments/INV-2041 2>&1' || true)
echo "$mtls" | grep -E '^\* SSL connection using|^< HTTP/|"invoice"|"status"' | head -5
show "the same call without a client certificate"
nocert=$(client 'curl -sS --cacert state/pki/internal-ca.crt https://payments.internal.harborledger.example:9444/payments/INV-2041 2>&1' || true)
echo "$nocert" | grep -oE '<title>[^<]*</title>|No required SSL certificate was sent|"error"[^}]*' | head -2

sleep 1
inpod "pkill -INT tcpdump" || true
sleep 1

section "6. Every hop in one capture (tshark reads the Server Hello of each handshake)"
inpod "tshark -r /lab/$OUT/hops.pcap -Y 'tls.handshake.type == 2' -T fields -E separator=' ' \
  -e tcp.srcport -e tls.handshake.extensions_key_share_group 2>/dev/null | python3 labs/s09/proxy/hops.py"

section "7. Live detection: what the proxy logged, and the handshakes without a post-quantum group"
docker logs "$PROXY" 2>/dev/null | grep '^port=' | tee "$OUT/access.log"
show "python3 labs/s09/proxy/pq_report.py < state/lab-9.8/access.log"
inpod "python3 labs/s09/proxy/pq_report.py < $OUT/access.log"

echo
status=0
if ! echo "$mtls" | grep -q "X25519MLKEM768" || ! echo "$mtls" | grep -q "< HTTP/1.1 200"; then
  echo "Not done yet: the service-to-service call did not get through over hybrid mTLS (exercise 9, part C)."
  status=1
fi
# The first request at the edge comes from the modern client (section 4): its group must be the hybrid one.
if ! grep -m1 "^port=8444 " "$OUT/access.log" | grep -qiE "group=(X25519MLKEM768|0x11ec) "; then
  echo "Not done yet: a modern client does not get a hybrid group at the edge (exercise 9, part B)."
  status=1
fi
[ "$status" = 0 ] && echo "Lab 9.8 done: hybrid at the edge, hybrid mTLS service to service, backend unchanged."
echo "Capture: $OUT/hops.pcap   Proxy log: $OUT/access.log"
exit "$status"
