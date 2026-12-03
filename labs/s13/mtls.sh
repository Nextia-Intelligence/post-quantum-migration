#!/usr/bin/env bash
# Capstone, backlog item 3 (internal-mtls-rsa): move the internal mTLS chain from RSA-2048 to ML-DSA-65 while
# Harbor Ledger serves. The pattern from lecture 11.4, for a whole CA: publish, switch, retire.
#
# 0. Before: the RSA-2048 chain of s12 (labs/s13/mtls/before.py). harbor serve runs, and a client calls
#    /invoices/INV-2041 every 100 ms for the whole lab: every call crosses the mTLS link to payments.
# 1. Publish: a new ML-DSA-65 internal CA, trusted next to the old one (SIGHUP for the payments server).
# 2. Switch the payments server's certificate. Then try to retire too early: refused.
# 3. Switch the API's client certificate.
# 4. Retire the RSA CA. An RSA client certificate someone kept is refused now.
# 5. Verify: no failed call, the payments link signs with ML-DSA-65.
# Everything goes to state/s13/mtls/ (your own state/ is not changed).
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s13/mtls
S=$HARBOR_STATE
API=8450
PAY=9450
rm -rf "$S" && mkdir -p "$S"
harbor setup >/dev/null
python3 labs/s13/mtls/before.py

harbor serve --port $API --payments-port $PAY > "$S/server.log" 2>&1 &
SERVER=$!
trap 'touch "$S/stop"; kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 100); do grep -q "^public API" "$S/server.log" && break; sleep 0.1; done
python3 labs/s13/mtls/calls.py $API "$S/stop" > "$S/calls.txt" &
CALLS=$!

mark=1
hup() {  # SIGHUP, then wait for the payments service to log the reload
  echo "\$ kill -HUP <server pid>"
  mark=$(($(wc -l < "$S/server.log") + 1))
  kill -HUP "$SERVER"
  for _ in $(seq 100); do tail -n +"$mark" "$S/server.log" | grep -q "^\[payments\] certificate reloaded" && break; sleep 0.05; done
  tail -n +"$mark" "$S/server.log" | grep "^\[payments\] certificate reloaded" | sed "s/^/  /"
}
link() {  # what the payments link looks like now, from the API's side: openssl s_client with the client certificate
  local out
  out="$(echo | openssl s_client -connect 127.0.0.1:$PAY -servername payments.internal.harborledger.example \
    -CAfile "$S/pki/internal-ca.crt" -cert "${1:-$S/pki/api-client.crt}" -key "${2:-$S/pki/api-client.key}" 2>&1 || true)"
  echo "  payments server: Peer signature type $(grep -m1 'Peer signature type' <<<"$out" | sed 's/.*: //')," \
    "$(grep -m1 'Verify return code' <<<"$out")"
  sleep 0.3
  echo "  last call to payments: $(grep '^\[payments\] GET' "$S/server.log" | tail -1 | sed 's/.*) client //')"
}
trust() { echo "  internal-ca.crt trusts: $(python3 -c "import sys; sys.path.insert(0,'src'); from harbor_ledger import pki; print(' + '.join(pki.internal_trust()))")"; }

sleep 1
echo "== 0. Before: the RSA-2048 chain, Harbor Ledger serving, a client calling every 100 ms"
trust
link

sleep 1
echo
echo "== 1. Publish: a new CA, trusted next to the old one"
echo "\$ harbor keys publish internal-ca"
harbor keys publish internal-ca | sed 's/^/  /'
hup

sleep 1
echo
echo "== 2. Switch the payments server's certificate"
echo "\$ harbor keys rotate payments-cert"
harbor keys rotate payments-cert | sed 's/^/  /'
hup
link
echo "\$ harbor keys retire internal-ca   (too early)"
harbor keys retire internal-ca 2>&1 | sed 's/^/  /' || true

sleep 1
echo
echo "== 3. Switch the API's client certificate (the API reads it at its next call: no signal)"
echo "\$ harbor keys rotate api-client-cert"
harbor keys rotate api-client-cert | sed 's/^/  /'
link

sleep 1
echo
echo "== 4. Retire the RSA CA"
cp "$S/pki/api-client.previous.crt" "$S/old-rsa-client.crt"; cp "$S/pki/api-client.previous.key" "$S/old-rsa-client.key"
echo "\$ harbor keys retire internal-ca"
harbor keys retire internal-ca | sed 's/^/  /'
hup
trust
echo "  an RSA client certificate someone kept:"
OUT="$(echo | openssl s_client -connect 127.0.0.1:$PAY -servername payments.internal.harborledger.example \
  -CAfile "$S/pki/internal-ca.crt" -cert "$S/old-rsa-client.crt" -key "$S/old-rsa-client.key" 2>&1 || true)"
sleep 0.3
grep -m1 "^\[payments\] handshake failed" "$S/server.log" | sed 's/^/  /' || echo "  (accepted?)"

sleep 1
echo
echo "== 5. Verify"
touch "$S/stop"
wait "$CALLS"
cat "$S/calls.txt"
link
