"""Lab 7.1, part 2: ML-DSA-65 in Python (pyca/cryptography 48 or newer), and together with the OpenSSL CLI.

    make lab-7.1      (part 1 is mldsa_cli.sh; this file runs after it and reads its files in state/lab-7.1)
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

REPO = Path(__file__).resolve().parents[3]
W = Path(os.environ.get("HARBOR_STATE", REPO / "state")).resolve() / "lab-7.1"


def valid(public_key, signature: bytes, data: bytes, context: bytes | None = None) -> bool:
    try:
        public_key.verify(signature, data, context)
        return True
    except InvalidSignature:
        return False


def main() -> None:
    invoice = (W / "invoice.json").read_bytes()
    changed = (W / "invoice-changed.json").read_bytes()

    print("== 1. Sign and verify")
    key = MLDSA65PrivateKey.generate()
    public = key.public_key()
    signature = key.sign(invoice)
    print(f"private key (seed): {len(key.private_bytes_raw())} bytes")
    print(f"public key:         {len(public.public_bytes_raw())} bytes")
    print(f"signature:          {len(signature)} bytes")
    print(f"valid for the invoice:         {valid(public, signature, invoice)}")
    print(f"valid for a changed invoice:   {valid(public, signature, changed)}")
    print(f"signing twice gives the same bytes: {key.sign(invoice) == signature}")

    print()
    print("== 2. Context strings")
    ctx_sig = key.sign(invoice, b"harbor-ledger-invoice")
    print(f"valid with the same context:   {valid(public, ctx_sig, invoice, b'harbor-ledger-invoice')}")
    print(f"valid without a context:       {valid(public, ctx_sig, invoice)}")
    try:
        key.sign(invoice, b"x" * 256)
    except ValueError as exc:
        print(f"a 256-byte context:            ValueError: {exc}")

    print()
    print("== 3. Together with the OpenSSL CLI (files from part 1)")
    cli_pub = serialization.load_pem_public_key((W / "signer.pub").read_bytes())
    cli_sig = (W / "invoice.sig").read_bytes()
    print(f"OpenSSL's signature, checked in Python: {valid(cli_pub, cli_sig, invoice)}")
    (W / "python.pub").write_bytes(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (W / "python.sig").write_bytes(signature)
    cmd = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "python.pub", "-in", "invoice.json", "-sigfile", "python.sig"]
    out = subprocess.run(cmd, cwd=W, capture_output=True, text=True)
    print(f"Python's signature, checked by OpenSSL: $ {' '.join(cmd)}")
    print(f"  {(out.stdout + out.stderr).strip()}")
    cli_key = serialization.load_pem_private_key((W / "signer.key").read_bytes(), password=None)
    print(f"OpenSSL's seed-only private key, loaded in Python: {type(cli_key).__name__}")


if __name__ == "__main__":
    main()
