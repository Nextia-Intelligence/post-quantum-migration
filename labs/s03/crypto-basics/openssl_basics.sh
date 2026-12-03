#!/usr/bin/env bash
# Lab 3.7, part 1: hash, MAC, encrypt, sign and verify invoice INV-2041 with the OpenSSL command line.
# Run it, then read it: every command is printed before it runs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
STATE="$(cd "$(dirname "${HARBOR_STATE:-state}")" 2>/dev/null && pwd)/$(basename "${HARBOR_STATE:-state}")"
W="$STATE/lab-3.7"
harbor setup >/dev/null
rm -rf "$W" && mkdir -p "$W"

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }

python3 -c 'import json,sys; sys.path.insert(0,"src"); from harbor_ledger.data import INVOICES; print(json.dumps(INVOICES["INV-2041"], indent=2))' > "$W/invoice.json"
sed 's/4820.00/9820.00/' "$W/invoice.json" > "$W/invoice-changed.json"
cd "$W"
echo "invoice.json and invoice-changed.json differ in one character (4820.00 -> 9820.00)."

section "1. Hash: the same input always gives the same 32 bytes; one changed character changes everything"
run openssl dgst -sha256 invoice.json invoice-changed.json
run openssl dgst -sha3-256 invoice.json

section "2. MAC: a hash with a secret key (HMAC-SHA256). Without the key you cannot make a valid tag"
KEY=$(openssl rand -hex 32)
echo "key: $KEY"
run openssl mac -digest SHA256 -macopt hexkey:"$KEY" -in invoice.json HMAC

section "3. Symmetric encryption: AES-256 with a random key and IV"
IV=$(openssl rand -hex 16)
run openssl enc -aes-256-ctr -K "$KEY" -iv "$IV" -in invoice.json -out invoice.ctr
echo "ciphertext: $(wc -c < invoice.ctr | tr -d ' ') bytes (same length as the plaintext: CTR is a stream mode)"
echo "Common mistake: encryption without authentication. Change one byte of the ciphertext and decrypt:"
python3 - <<'PY'
data = bytearray(open("invoice.ctr", "rb").read())
pos = open("invoice.json", "rb").read().index(b"4820")
data[pos] ^= ord("4") ^ ord("9")          # the attacker does not know the key
open("invoice-tampered.ctr", "wb").write(data)
PY
run openssl enc -d -aes-256-ctr -K "$KEY" -iv "$IV" -in invoice-tampered.ctr
echo "No error, and the amount changed. AES-GCM (an AEAD mode) would reject this. openssl enc has no AEAD modes:"
run openssl enc -aes-256-gcm -K "$KEY" -iv "$IV" -in invoice.json -out /dev/null || true
echo "That is why Harbor Ledger encrypts backups with AES-GCM in Python (part 2 of this lab)."

section "4. Sign and verify with ECDSA P-256 (the algorithm of Harbor Ledger's API certificate)"
run openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.key
run openssl pkey -in signer.key -pubout -out signer.pub
run openssl dgst -sha256 -sign signer.key -out invoice.sig invoice.json
echo "signature: $(wc -c < invoice.sig | tr -d ' ') bytes (DER-encoded r and s)"
run openssl dgst -sha256 -verify signer.pub -signature invoice.sig invoice.json
run openssl dgst -sha256 -verify signer.pub -signature invoice.sig invoice-changed.json || true

section "5. Sign and verify with Ed25519"
run openssl genpkey -algorithm ED25519 -out ed.key
run openssl pkey -in ed.key -pubout -out ed.pub
run openssl pkeyutl -sign -rawin -inkey ed.key -in invoice.json -out invoice.ed.sig
echo "signature: $(wc -c < invoice.ed.sig | tr -d ' ') bytes"
run openssl pkeyutl -verify -rawin -pubin -inkey ed.pub -in invoice.json -sigfile invoice.ed.sig

section "6. Certificates: who signed Harbor Ledger's API certificate, and does the chain verify?"
run openssl x509 -in "$STATE/pki/api-server.crt" -noout -subject -issuer -ext subjectAltName
openssl x509 -in "$STATE/pki/api-server.crt" -noout -text | grep -E "Public Key Algorithm|NIST CURVE|Signature Algorithm" | sed 's/^ *//' | sort -u
run openssl verify -CAfile "$STATE/pki/api-ca.crt" "$STATE/pki/api-server.crt"
run openssl verify -CAfile "$STATE/pki/internal-ca.crt" "$STATE/pki/api-server.crt" || true
