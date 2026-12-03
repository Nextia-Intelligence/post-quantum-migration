#!/usr/bin/env bash
# Lab 7.4: Harbor Ledger's release signing moves from RSA-3072 to ML-DSA-65; a long-lived SLH-DSA root endorses
# the release key; then your manifest code (exercise 7, part B).
# Run it, then read it: every command is printed before it runs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO="$PWD"
export PATH="$PWD/bin:$PATH"
STATE="$(cd "$(dirname "${HARBOR_STATE:-state}")" 2>/dev/null && pwd)/$(basename "${HARBOR_STATE:-state}")"
W="$STATE/lab-7.4"
harbor setup >/dev/null
rm -rf "$W" && mkdir -p "$W"

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }
bytes() { wc -c < "$1" | tr -d ' '; }

section "1. Build and sign a release: ML-DSA-65, plus the legacy RSA-3072 signature for old verifiers"
REL="$(harbor release build | cut -d' ' -f1)"
cp "$REL" "$W/" && cd "$W"
REL="$(basename "$REL")"
run harbor release sign "$REL"
run harbor release verify "$REL"

section "2. A customer checks it with the OpenSSL CLI. The context string is part of the signature"
CTX=$(printf 'harbor-ledger-release' | od -An -tx1 | tr -d ' \n')
run openssl pkeyutl -verify -rawin -pubin -inkey "$STATE/keys/release-mldsa65.pub" -pkeyopt hexcontext-string:"$CTX" \
  -in "$REL" -sigfile "$REL.mldsa65.sig"
echo "The same command without the context:"
run openssl pkeyutl -verify -rawin -pubin -inkey "$STATE/keys/release-mldsa65.pub" -in "$REL" -sigfile "$REL.mldsa65.sig" || true

section "3. Downgrade: an attacker deletes the ML-DSA signature and leaves the RSA one"
run rm "$REL.mldsa65.sig"
run harbor release verify "$REL" || true
echo "Only an old verifier, by explicit choice, falls back to RSA:"
run harbor release verify "$REL" --allow-legacy

section "4. A long-lived root of trust: SLH-DSA (FIPS 205, hash-based, stateless) endorses the ML-DSA release key"
run openssl genpkey -algorithm SLH-DSA-SHA2-128s -out root-slh.key
run openssl req -x509 -new -key root-slh.key -days 7300 -subj "/O=Harbor Ledger (test)/CN=Harbor Ledger Release Root" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" -out root-slh.crt
cat > codesign.ext <<EXT
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = codeSigning
EXT
run openssl req -new -key "$STATE/keys/release-mldsa65.key" -subj "/O=Harbor Ledger (test)/CN=Harbor Ledger release signing" -out release.csr
START=$(date +%s%N)
run openssl x509 -req -in release.csr -CA root-slh.crt -CAkey root-slh.key -days 730 -extfile codesign.ext -out release-signing.crt
echo "signing one certificate with SLH-DSA-SHA2-128s took $(( ($(date +%s%N) - START) / 1000000 )) ms"
openssl x509 -in release-signing.crt -noout -text | grep -E "Signature Algorithm|Public Key Algorithm" | sed 's/^ *//' | sort -u
run openssl verify -CAfile root-slh.crt release-signing.crt
SIG_LEN=$(openssl asn1parse -in release-signing.crt | tail -1 | sed -E 's/.* l= *([0-9]+) prim.*/\1/')
echo "SLH-DSA-SHA2-128s signature in the certificate: $(( SIG_LEN - 1 )) bytes; root public key: 32 bytes"
echo "certificate sizes (DER): root $(openssl x509 -in root-slh.crt -outform DER | wc -c | tr -d ' ') bytes, release signing $(openssl x509 -in release-signing.crt -outform DER | wc -c | tr -d ' ') bytes"

section "5. LMS and XMSS (NIST SP 800-208, the CNSA 2.0 choice for firmware): in this image?"
echo '$ openssl list -signature-algorithms | grep -i -E "lms|xmss"'
openssl list -signature-algorithms | grep -i -E "lms|xmss" || echo "not in OpenSSL $(openssl version | cut -d' ' -f2) (OpenSSL 3.6 added LMS verification only); pyca/cryptography has neither"

section "6. Your code: sign and verify a release manifest (exercise 7, part B)"
cd "$REPO" && python3 labs/s07/exercise/manifest.py
