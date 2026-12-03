#!/usr/bin/env bash
# Prove the lab environment can do post-quantum cryptography: OpenSSL CLI, Python, and both together.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="${SMOKE_DIR:-${HARBOR_STATE:-state}/smoke}"
rm -rf "$WORK" && mkdir -p "$WORK"

bash labs/smoke/pqc_cli.sh "$WORK"
echo
python3 labs/smoke/pqc_python.py "$WORK"
echo
echo "== The OpenSSL CLI decapsulates the ciphertext Python made"
echo "\$ openssl pkeyutl -decap -inkey mlkem768.key -in python-ciphertext.bin -secret cli-secret.bin"
openssl pkeyutl -decap -inkey "$WORK/mlkem768.key" -in "$WORK/python-ciphertext.bin" -secret "$WORK/cli-secret.bin"
if cmp -s "$WORK/python-secret.bin" "$WORK/cli-secret.bin"; then
  echo "ML-KEM-768: Python and the OpenSSL CLI agree on the shared secret"
else
  echo "ERROR: secrets differ" >&2; exit 1
fi
