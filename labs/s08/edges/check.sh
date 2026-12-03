#!/usr/bin/env bash
# Lab 8.3: which key-exchange group does a public endpoint negotiate with a modern client?
#
#   bash labs/s08/edges/check.sh [host ...]      (default: two public sites, needs internet access)
#
# The client is openssl s_client with OpenSSL 3.5's default groups (X25519MLKEM768 and X25519 key shares), like a
# current browser. Run it against your own domain to see what your CDN or load balancer does.
set -uo pipefail
HOSTS=("$@")
[ ${#HOSTS[@]} -gt 0 ] || HOSTS=(www.cloudflare.com aws.amazon.com)
for host in "${HOSTS[@]}"; do
  echo "\$ openssl s_client -connect $host:443 -brief"
  echo | timeout 10 openssl s_client -connect "$host:443" -servername "$host" -brief 2>&1 \
    | grep -E "^(Protocol version|Negotiated TLS1.3 group|Peer Temp Key):|error|refused" | sed 's/^/  /'
  echo "\$ curl -sI https://$host/ | grep -iE '^(server|via):'     (who terminates TLS)"
  curl -sI --max-time 10 "https://$host/" | grep -iE '^(server|via):' | tr -d '\r' | sed 's/^/  /'
  echo
done
