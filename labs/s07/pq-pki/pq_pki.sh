#!/usr/bin/env bash
# Lab 7.2: a post-quantum test PKI for Harbor Ledger (ML-DSA certificates, RFC 9881) with the OpenSSL CLI,
# compared with today's ECDSA P-256 chain, then a real TLS 1.3 handshake with each chain.
# Run it, then read it: every command is printed before it runs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
STATE="$(cd "$(dirname "${HARBOR_STATE:-state}")" 2>/dev/null && pwd)/$(basename "${HARBOR_STATE:-state}")"
W="$STATE/lab-7.2"
HOST=api.harborledger.example
PORT=9444
harbor setup >/dev/null
rm -rf "$W" && mkdir -p "$W"
cd "$W"

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }
der() { openssl x509 -in "$1" -outform DER | wc -c | tr -d ' '; }

cat > leaf.ext <<EXT
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$HOST, DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
EXT
cat > ca.ext <<EXT
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EXT

section "1. A post-quantum root CA: ML-DSA-65 key, self-signed, 10 years"
run openssl genpkey -algorithm ML-DSA-65 -out pq-root.key
run openssl req -x509 -new -key pq-root.key -days 3650 -subj "/O=Harbor Ledger (test)/CN=Harbor Ledger PQ Test Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign" -out pq-root.crt

section "2. The API server's certificate, signed by the root"
run openssl genpkey -algorithm ML-DSA-65 -out pq-api.key
run openssl req -new -key pq-api.key -subj "/O=Harbor Ledger (test)/CN=$HOST" -out pq-api.csr
run openssl x509 -req -in pq-api.csr -CA pq-root.crt -CAkey pq-root.key -days 90 -extfile leaf.ext -out pq-api.crt
openssl x509 -in pq-api.crt -noout -text | grep -E "Signature Algorithm|Public Key Algorithm|Subject:|Issuer:|DNS:" | sed 's/^ *//' | sort -u
run openssl verify -CAfile pq-root.crt pq-api.crt

section "3. Certificate sizes in bytes (DER), today's chain and the new one"
printf '%-34s %8s %8s\n' "" "root" "server"
printf '%-34s %8s %8s\n' "ECDSA P-256 (state/pki, today)" "$(der "$STATE/pki/api-ca.crt")" "$(der "$STATE/pki/api-server.crt")"
printf '%-34s %8s %8s\n' "ML-DSA-65 (this lab)" "$(der pq-root.crt)" "$(der pq-api.crt)"

section "4. A web-shaped chain: root -> intermediate CA -> server (servers send the intermediate too)"
openssl genpkey -algorithm ML-DSA-65 -out pq-int.key
openssl req -new -key pq-int.key -subj "/O=Harbor Ledger (test)/CN=Harbor Ledger PQ Issuing CA" -out pq-int.csr
openssl x509 -req -in pq-int.csr -CA pq-root.crt -CAkey pq-root.key -days 1825 -extfile ca.ext -out pq-int.crt 2>/dev/null
openssl x509 -req -in pq-api.csr -CA pq-int.crt -CAkey pq-int.key -days 90 -extfile leaf.ext -out pq-api-via-int.crt 2>/dev/null
echo "intermediate CA: $(der pq-int.crt) bytes"
run openssl verify -CAfile pq-root.crt -untrusted pq-int.crt pq-api-via-int.crt

# One TLS 1.3 handshake against `openssl s_server`; print what the client saw and how many bytes it read.
handshake() {  # label cert key cafile [chain]
  local label=$1 cert=$2 key=$3 ca=$4 chain=${5:-}
  openssl s_server -quiet -accept $PORT -tls1_3 -cert "$cert" -key "$key" ${chain:+-cert_chain "$chain"} -www \
    > server.log 2>&1 &
  local pid=$!
  for _ in $(seq 50); do openssl s_client -connect 127.0.0.1:$PORT </dev/null >/dev/null 2>&1 && break; sleep 0.1; done
  local out
  out=$(openssl s_client -connect 127.0.0.1:$PORT -servername $HOST -CAfile "$ca" -verify_return_error </dev/null 2>&1)
  kill $pid 2>/dev/null; wait $pid 2>/dev/null || true
  printf '%-36s %s | %s | %s\n' "$label" \
    "$(grep -m1 -o 'handshake has read [0-9]* bytes' <<<"$out" | grep -o '[0-9]*') bytes from the server" \
    "$(grep -m1 'Peer signature type' <<<"$out" | sed 's/.*: //')" \
    "$(grep -m1 'Verify return code' <<<"$out" | sed 's/^ *//')"
}

section "5. TLS 1.3 handshakes with openssl s_server and s_client: bytes the client reads before it can send a request"
handshake "ECDSA P-256 chain (today)" "$STATE/pki/api-server.crt" "$STATE/pki/api-server.key" "$STATE/pki/api-ca.crt"
handshake "ML-DSA-65, root -> server" pq-api.crt pq-api.key pq-root.crt
handshake "ML-DSA-65, root -> intermediate -> server" pq-api-via-int.crt pq-api.key pq-root.crt pq-int.crt

section "6. curl, a client you did not write, trusts only the ML-DSA root"
openssl s_server -quiet -accept $PORT -tls1_3 -cert pq-api.crt -key pq-api.key -www > server.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do openssl s_client -connect 127.0.0.1:$PORT </dev/null >/dev/null 2>&1 && break; sleep 0.1; done
run curl -sS -v --cacert pq-root.crt --resolve $HOST:$PORT:127.0.0.1 https://$HOST:$PORT/ -o /dev/null 2>&1 \
  | grep -E "SSL connection|subject:|issuer:|SSL certificate verify|HTTP/1" || true
echo "And with today's ECDSA root as the only trust anchor:"
run curl -sS --cacert "$STATE/pki/api-ca.crt" --resolve $HOST:$PORT:127.0.0.1 https://$HOST:$PORT/ -o /dev/null 2>&1 || true
