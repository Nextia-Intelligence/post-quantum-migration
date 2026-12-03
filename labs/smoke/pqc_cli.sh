#!/usr/bin/env bash
# Smoke check: ML-KEM and ML-DSA with the OpenSSL 3.5 command line.
# Proves the lab environment can do what sections 6 and 7 need. Full labs come later.
set -euo pipefail

WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK"
cd "$WORK"

run() { echo "\$ $*"; "$@"; }
hex() { od -An -tx1 -v "$1" | tr -d ' \n'; echo; }

echo "== OpenSSL"
run openssl version

echo
echo "== ML-KEM-768: key encapsulation"
run openssl genpkey -algorithm ML-KEM-768 -out mlkem768.key
run openssl pkey -in mlkem768.key -pubout -out mlkem768.pub
# The sender has only the public key. It gets a shared secret and a ciphertext to send.
run openssl pkeyutl -encap -pubin -inkey mlkem768.pub -out ciphertext.bin -secret sender-secret.bin
# The receiver uses its private key to get the same secret out of the ciphertext.
run openssl pkeyutl -decap -inkey mlkem768.key -in ciphertext.bin -secret receiver-secret.bin
echo "ciphertext:      $(wc -c < ciphertext.bin | tr -d ' ') bytes"
echo "sender secret:   $(hex sender-secret.bin)"
echo "receiver secret: $(hex receiver-secret.bin)"
cmp -s sender-secret.bin receiver-secret.bin && echo "ML-KEM-768: shared secrets match"

echo
echo "== ML-DSA-65: sign and verify"
printf 'Harbor Ledger release 1.4.0\n' > message.txt
run openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
run openssl pkey -in mldsa65.key -pubout -out mldsa65.pub
run openssl pkeyutl -sign -rawin -inkey mldsa65.key -in message.txt -out message.sig
echo "signature: $(wc -c < message.sig | tr -d ' ') bytes"
run openssl pkeyutl -verify -rawin -pubin -inkey mldsa65.pub -in message.txt -sigfile message.sig
printf 'Harbor Ledger release 1.4.1\n' > tampered.txt
echo "\$ openssl pkeyutl -verify ... -in tampered.txt -sigfile message.sig"
if openssl pkeyutl -verify -rawin -pubin -inkey mldsa65.pub -in tampered.txt -sigfile message.sig 2>/dev/null; then
  echo "ERROR: a tampered message verified" >&2; exit 1
fi

echo
echo "== Hybrid TLS group X25519MLKEM768 is available"
openssl list -tls1_3 -tls-groups | tr ':' '\n' | grep -E '^X25519MLKEM768$'
echo
echo "PQC CLI smoke check: OK"
