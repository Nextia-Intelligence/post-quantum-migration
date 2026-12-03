"""Smoke check: ML-KEM and ML-DSA in Python with pyca/cryptography.

    python3 labs/smoke/pqc_python.py [WORK_DIR]

If WORK_DIR holds keys made by pqc_cli.sh, it also checks that Python and the OpenSSL CLI
work together: Python encapsulates to the CLI's ML-KEM public key (scripts/smoke.sh then decapsulates
it with the CLI) and verifies the CLI's ML-DSA signature.

Note: OpenSSL 3.5 writes ML-KEM and ML-DSA private keys with both the seed and the expanded key by
default. pyca/cryptography reads only the seed form. To share a private key, create it with
`openssl genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=seed-only`.
"""

from __future__ import annotations

import sys
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def main(work: Path | None) -> None:
    print(f"pyca/cryptography {cryptography.__version__}, backend {backend.openssl_version_text()}")

    print("\n== ML-KEM-768: key encapsulation")
    receiver_key = MLKEM768PrivateKey.generate()
    public_key = receiver_key.public_key()
    shared_secret, ciphertext = public_key.encapsulate()     # sender: public key only
    recovered = receiver_key.decapsulate(ciphertext)           # receiver: private key
    print(f"public key: {len(public_key.public_bytes_raw())} bytes, ciphertext: {len(ciphertext)} bytes")
    print(f"sender secret:   {shared_secret.hex()}")
    print(f"receiver secret: {recovered.hex()}")
    assert shared_secret == recovered
    print("ML-KEM-768: shared secrets match")

    print("\n== ML-DSA-65: sign and verify")
    signing_key = MLDSA65PrivateKey.generate()
    message = b"Harbor Ledger release 1.4.0\n"
    signature = signing_key.sign(message)
    print(f"public key: {len(signing_key.public_key().public_bytes_raw())} bytes, signature: {len(signature)} bytes")
    signing_key.public_key().verify(signature, message)
    print("ML-DSA-65: signature verified")
    try:
        signing_key.public_key().verify(signature, b"Harbor Ledger release 1.4.1\n")
        raise SystemExit("ERROR: a tampered message verified")
    except InvalidSignature:
        print("ML-DSA-65: tampered message rejected (InvalidSignature)")

    if work and (work / "mlkem768.key").exists():
        print(f"\n== Python and the OpenSSL CLI together (keys from {work})")
        cli_kem_pub = load_pem_public_key((work / "mlkem768.pub").read_bytes())
        secret, ct = cli_kem_pub.encapsulate()
        (work / "python-ciphertext.bin").write_bytes(ct)
        (work / "python-secret.bin").write_bytes(secret)
        print("ML-KEM-768: Python encapsulated to the CLI public key -> python-ciphertext.bin")
        cli_dsa_pub = load_pem_public_key((work / "mldsa65.pub").read_bytes())
        cli_dsa_pub.verify((work / "message.sig").read_bytes(), (work / "message.txt").read_bytes())
        print("ML-DSA-65: Python verified the signature made by the OpenSSL CLI")

    print("\nPQC Python smoke check: OK")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
