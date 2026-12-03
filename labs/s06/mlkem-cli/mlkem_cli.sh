#!/usr/bin/env bash
# Lab 6.1: ML-KEM-768 with the OpenSSL command line. Key generation, encapsulation, decapsulation, what each file
# is, what happens with a changed ciphertext, and the private key format that pyca/cryptography cannot read.
# Run it, then read it: every command is printed before it runs. Files stay in state/lab-6.1/.
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO="$PWD"
STATE="$(cd "$(dirname "${HARBOR_STATE:-state}")" 2>/dev/null && pwd)/$(basename "${HARBOR_STATE:-state}")"
W="$STATE/lab-6.1"
rm -rf "$W" && mkdir -p "$W"
cd "$W"

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }
hex() { od -An -tx1 -v "$1" | tr -d ' \n'; echo; }
size() { wc -c < "$1" | tr -d ' '; }
der_size() { grep -v -- '-----' "$1" | openssl base64 -d | wc -c | tr -d ' '; }   # the bytes inside the PEM

run openssl version

section "1. The receiver makes a key pair"
run openssl genpkey -algorithm ML-KEM-768 -out receiver.key
run openssl pkey -in receiver.key -pubout -out receiver.pub

section "2. The sender encapsulates: it needs only the public key"
run openssl pkeyutl -encap -pubin -inkey receiver.pub -out ciphertext.bin -secret sender.secret
echo "sender secret:   $(hex sender.secret)"

section "3. The receiver decapsulates the ciphertext with its private key"
run openssl pkeyutl -decap -inkey receiver.key -in ciphertext.bin -secret receiver.secret
echo "receiver secret: $(hex receiver.secret)"
cmp -s sender.secret receiver.secret && echo "the two secrets match"

section "4. What each file is"
printf '%-18s %6s %6s  %s\n' file PEM DER "what it is"
printf '%-18s %6s %6s  %s\n' receiver.key "$(size receiver.key)" "$(der_size receiver.key)" "private key (PKCS#8): seed AND expanded key. Keep it secret"
printf '%-18s %6s %6s  %s\n' receiver.pub "$(size receiver.pub)" "$(der_size receiver.pub)" "public key (SubjectPublicKeyInfo), 1184 bytes inside"
printf '%-18s %6s %6s  %s\n' ciphertext.bin "-" "$(size ciphertext.bin)" "ciphertext: the only thing the sender sends"
printf '%-18s %6s %6s  %s\n' sender.secret "-" "$(size sender.secret)" "shared secret: never sent, use it as a key"
echo "\$ openssl pkey -in receiver.key -text -noout | grep -v '^ '"
openssl pkey -in receiver.key -text -noout | grep -v '^ '

section "5. Flip one bit of the ciphertext, then decapsulate"
python3 -c 'b = bytearray(open("ciphertext.bin", "rb").read()); b[100] ^= 1; open("changed.bin", "wb").write(b)'
echo "changed.bin: ciphertext.bin with one bit flipped in byte 100"
run openssl pkeyutl -decap -inkey receiver.key -in changed.bin -secret changed.secret
echo "exit code: $?"
echo "secret:          $(hex changed.secret)"
cmp -s changed.secret sender.secret || echo "no error, and a different secret (ML-KEM's implicit rejection): the check comes later, from your AEAD"

section "6. Gotcha: pyca/cryptography cannot read OpenSSL's default private key"
LOAD="$REPO/labs/s06/mlkem-cli/load_key.py"
echo "\$ python3 labs/s06/mlkem-cli/load_key.py receiver.key"
python3 "$LOAD" receiver.key
echo "Fix: write the private key in the seed-only form"
run openssl genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=seed-only -out seed-only.key
run openssl pkey -in receiver.key -provparam ml-kem.output_formats=seed-only -out receiver-seed.key
printf '%-18s %6s %6s\n' file PEM DER
for f in receiver.key seed-only.key receiver-seed.key; do printf '%-18s %6s %6s\n' "$f" "$(size $f)" "$(der_size $f)"; done
echo "\$ python3 labs/s06/mlkem-cli/load_key.py seed-only.key"
python3 "$LOAD" seed-only.key
echo "\$ python3 labs/s06/mlkem-cli/load_key.py receiver-seed.key"
python3 "$LOAD" receiver-seed.key
run openssl pkeyutl -decap -inkey receiver-seed.key -in ciphertext.bin -secret converted.secret
cmp -s converted.secret sender.secret && echo "the converted key is the same key: same secret"
