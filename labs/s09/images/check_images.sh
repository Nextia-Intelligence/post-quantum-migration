#!/usr/bin/env bash
# Lab 9.6: which OpenSSL is inside a container image, and does it offer the hybrid group?
#
# Runs on your machine (it starts containers, so it needs Docker). For each image: the OpenSSL that Python's ssl
# module or the openssl command loads, then a TLS 1.3 handshake from that image to a server in the lab image that
# accepts any group (OpenSSL 3.5 defaults). The group that comes back is what the image offers first.
# Add your own images:  bash labs/s09/images/check_images.sh your/image:tag ...
set -euo pipefail
cd "$(dirname "$0")/../../.."

IMAGE="${IMAGE:-post-quantum-lab:1}"
NET=pq-s09-images
SRV=pq-s09-tls-server
DEFAULT_IMAGES=(
  "python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"
  "python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
  "nginx:1.31.10-alpine@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae"
)
[ $# -gt 0 ] && IMAGES=("$@") || IMAGES=("${DEFAULT_IMAGES[@]}")

cleanup() { docker rm -f "$SRV" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create "$NET" >/dev/null
docker run --rm -v "$PWD":/lab -w /lab "$IMAGE" bin/harbor setup >/dev/null
# A TLS 1.3 server with OpenSSL 3.5's default groups (hybrid first, classical groups too).
docker run -d --name "$SRV" --network "$NET" --network-alias tls-server -v "$PWD":/lab -w /lab "$IMAGE" \
  openssl s_server -accept 4433 -tls1_3 -cert state/pki/api-server.crt -key state/pki/api-server.key -www -quiet >/dev/null
sleep 1

# Inside each image: the OpenSSL version, then one request with the image's own TLS client (Python's ssl module if the
# image has Python, else the openssl command). The server's page lists the groups the client offered, in order.
PROBE='
if command -v python3 >/dev/null 2>&1; then
  python3 - <<PY
import socket, ssl
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("tls-server", 4433)), server_hostname="tls-server")
s.sendall(b"GET / HTTP/1.0\r\n\r\n"); page = b""
while (chunk := s.recv(65536)): page += chunk
print("  TLS library:   ", ssl.OPENSSL_VERSION, "(Python ssl module)")
print("  client offers: ", [l for l in page.decode().splitlines() if l.startswith("Supported groups")][0].split(": ")[1])
PY
elif command -v openssl >/dev/null 2>&1; then
  echo "  TLS library:    $(openssl version) (openssl command)"
  printf "GET / HTTP/1.0\r\n\r\n" | openssl s_client -quiet -connect tls-server:4433 2>/dev/null \
    | grep -m1 "^Supported groups" | sed "s/^Supported groups: /  client offers:  /"
else
  echo "  TLS library:    $( (apk info -v 2>/dev/null | grep "^libssl") || (dpkg-query -W -f "\${Package} \${Version}" "libssl3*" 2>/dev/null) ) (package; no TLS client in this image)"
fi'

for img in "${IMAGES[@]}"; do
  echo
  echo "== ${img%@*}"
  docker run --rm --network "$NET" --entrypoint sh "$img" -c "$PROBE" 2>&1 | grep -E "TLS library|client offers|rror"
done
