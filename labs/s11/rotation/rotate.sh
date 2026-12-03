#!/usr/bin/env bash
# Lab 11.4, parts 1 to 3: rotate keys and certificates while Harbor Ledger keeps serving.
#
# 1. The session token key: rotate, keep the previous key for one token lifetime, then retire it.
# 2. The API certificate: a new key and certificate, loaded by the running server on SIGHUP, while a client calls
#    the API every 50 ms. Count the failures.
# 3. An ECDSA and an ML-DSA certificate on one server: which client gets which, and the trust-store trap.
# Everything goes to state/s11/rotation/ (your own state/ is not changed).
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s11/rotation
S=$HARBOR_STATE
rm -rf "$S" && mkdir -p "$S"
harbor setup >/dev/null
kid() { python3 -c "import base64,json,sys; h=sys.argv[1].split('.')[0]; print(json.loads(base64.urlsafe_b64decode(h+'='*(-len(h)%4)))['kid'])" "$1"; }
verify() { if harbor token verify "$1" >/dev/null 2>"$S/err"; then echo "  $2: verified"; else echo "  $2: $(cat "$S/err")"; fi; }

echo "== 1. Rotate the session token key"
T1="$(harbor token issue)"
echo "  token T1 issued with kid $(kid "$T1")"
echo "\$ harbor keys rotate tokens"
harbor keys rotate tokens | sed 's/^/  /'
T2="$(harbor token issue)"
echo "  token T2 issued with kid $(kid "$T2")"
verify "$T1" "T1 (old kid)"
verify "$T2" "T2 (new kid)"
echo "\$ harbor keys retire tokens"
harbor keys retire tokens 2>&1 | sed 's/^/  /' || true
echo "\$ harbor keys retire tokens --force   (in the lab we don't wait an hour)"
harbor keys retire tokens --force | sed 's/^/  /'
verify "$T1" "T1 (old kid)"
verify "$T2" "T2 (new kid)"

echo
echo "== 2. Rotate the API certificate while clients call the API"
harbor serve --port 8448 --payments-port 9448 > "$S/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/8448) 2>/dev/null && break; sleep 0.1; done
python3 labs/s11/rotation/watch.py 8448 6 > "$S/watch.txt" &
WATCH=$!
sleep 2
echo "\$ harbor keys rotate api-cert"
harbor keys rotate api-cert | sed 's/^/  /'
echo "\$ kill -HUP <server pid>"
kill -HUP "$SERVER"
wait "$WATCH"
echo "What the client saw (a TLS connection every 50 ms for 6 seconds):"
cat "$S/watch.txt"
echo "What the server logged:"
grep -E "^\[api\].*reload" "$S/server.log" | sed 's/^/  /'
kill "$SERVER" 2>/dev/null || true

echo
echo "== 3. Two certificates on one server: ECDSA P-256 (today) and ML-DSA-65 (a test root, as in lab 7.2)"
P="$S/pq"
mkdir -p "$P"
printf "subjectAltName=DNS:api.harborledger.example\nextendedKeyUsage=serverAuth\n" > "$P/ext"
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout "$P/root.key" -out "$P/root.crt" -days 3650 \
  -subj "/O=Harbor Ledger (test)/CN=Harbor Ledger PQ Test Root" 2>/dev/null
openssl req -newkey ML-DSA-65 -nodes -keyout "$P/api.key" -out "$P/api.csr" -subj "/CN=api.harborledger.example" 2>/dev/null
openssl x509 -req -in "$P/api.csr" -CA "$P/root.crt" -CAkey "$P/root.key" -out "$P/api.crt" -days 90 -extfile "$P/ext" 2>/dev/null
cat "$S/pki/api-ca.crt" "$P/root.crt" > "$P/both-roots.crt"
echo "\$ openssl s_server -cert api-server.crt (ECDSA) -dcert pq/api.crt (ML-DSA-65) ..."
openssl s_server -accept 8449 -cert "$S/pki/api-server.crt" -key "$S/pki/api-server.key" \
  -dcert "$P/api.crt" -dkey "$P/api.key" -tls1_3 -www -quiet > /dev/null 2>&1 &
TEST_SERVER=$!
trap 'kill $SERVER $TEST_SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/8449) 2>/dev/null && break; sleep 0.1; done
client() {  # label, CA file, extra s_client options
  local out
  out="$(echo | openssl s_client -connect 127.0.0.1:8449 -servername api.harborledger.example -CAfile "$2" ${3:-} 2>&1 || true)"
  printf "  %-52s %-26s %s\n" "$1" "$(grep -m1 'Peer signature type' <<<"$out" | sed 's/.*: //')" \
    "$(grep -m1 'Verify return code' <<<"$out" | sed 's/Verify return code: //')"
}
printf "  %-52s %-26s %s\n" "client" "certificate it got" "verification"
client "OpenSSL 3.5 defaults, trusts both roots" "$P/both-roots.crt"
client "offers ECDSA signatures only, trusts the old root" "$S/pki/api-ca.crt" "-sigalgs ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"
client "OpenSSL 3.5 defaults, trusts only the old root" "$S/pki/api-ca.crt"
