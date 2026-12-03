#!/usr/bin/env bash
# Lab 7.1, part 1: ML-DSA-65 with the OpenSSL command line (OpenSSL 3.5 or newer).
# Run it, then read it: every command is printed before it runs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
STATE="$(cd "$(dirname "${HARBOR_STATE:-state}")" 2>/dev/null && pwd)/$(basename "${HARBOR_STATE:-state}")"
W="$STATE/lab-7.1"
rm -rf "$W" && mkdir -p "$W"

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }
bytes() { wc -c < "$1" | tr -d ' '; }

python3 -c 'import json,sys; sys.path.insert(0,"src"); from harbor_ledger.data import INVOICES; print(json.dumps(INVOICES["INV-2041"], indent=2))' > "$W/invoice.json"
sed 's/4820.00/9820.00/' "$W/invoice.json" > "$W/invoice-changed.json"
cd "$W"

section "1. A key pair. The private key file holds a 32-byte seed; everything else is derived from it"
run openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out signer.key
run openssl pkey -in signer.key -pubout -out signer.pub
openssl pkey -pubin -in signer.pub -outform DER -out signer.pub.der
echo "public key: $(bytes signer.pub.der) bytes in DER = 22 bytes of algorithm header + 1952 bytes of key"

section "2. Sign and verify. ML-DSA signs the message itself: no separate hash step, so use -rawin"
run openssl pkeyutl -sign -rawin -inkey signer.key -in invoice.json -out invoice.sig
echo "signature: $(bytes invoice.sig) bytes"
run openssl pkeyutl -verify -rawin -pubin -inkey signer.pub -in invoice.json -sigfile invoice.sig
run openssl pkeyutl -verify -rawin -pubin -inkey signer.pub -in invoice-changed.json -sigfile invoice.sig || true
echo "Common mistake: the ECDSA habit of choosing a hash first (openssl dgst -sha256, lecture 3.7):"
run openssl dgst -sha256 -sign signer.key -out invoice.dgst.sig invoice.json || true

section "3. Sign the same invoice twice: different bytes (hedged signing, the FIPS 204 default), both valid"
run openssl pkeyutl -sign -rawin -inkey signer.key -in invoice.json -out invoice-2.sig
cmp -s invoice.sig invoice-2.sig && echo "same bytes" || echo "different bytes"
run openssl pkeyutl -verify -rawin -pubin -inkey signer.pub -in invoice.json -sigfile invoice-2.sig

section "4. A context string binds a signature to its purpose (FIPS 204: 0 to 255 bytes, empty by default)"
run openssl pkeyutl -sign -rawin -inkey signer.key -in invoice.json -out invoice-ctx.sig -pkeyopt context-string:harbor-ledger-invoice
echo "Verify with the same context:"
run openssl pkeyutl -verify -rawin -pubin -inkey signer.pub -in invoice.json -sigfile invoice-ctx.sig -pkeyopt context-string:harbor-ledger-invoice
echo "Verify without it (or with another one):"
run openssl pkeyutl -verify -rawin -pubin -inkey signer.pub -in invoice.json -sigfile invoice-ctx.sig || true

section "5. The three parameter sets (FIPS 204): sizes in bytes"
printf '%-12s %12s %12s\n' "" "public key" "signature"
for n in 44 65 87; do
  openssl genpkey -algorithm "ML-DSA-$n" -out "k$n.key"
  openssl pkey -in "k$n.key" -pubout -outform DER -out "k$n.der"
  openssl pkeyutl -sign -rawin -inkey "k$n.key" -in invoice.json -out "k$n.sig"
  printf '%-12s %12s %12s\n' "ML-DSA-$n" "$(( $(bytes k$n.der) - 22 ))" "$(bytes k$n.sig)"
done
