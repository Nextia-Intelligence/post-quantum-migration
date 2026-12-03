"""Lab 3.7, part 2: encrypt, hash, sign and verify an invoice in Python.

Fill in the four functions marked TODO, then run:

    python3 labs/s03/crypto-basics/crypto_lab.py      # see what your code does
    make check-s03                                    # the checks for this lab

The library is pyca/cryptography, the same one Harbor Ledger uses.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12  # the standard nonce size for AES-GCM


def fingerprint(data: bytes) -> str:
    """The SHA-256 hash of the data, as 64 hex characters. (Done for you, as an example.)"""
    return hashlib.sha256(data).hexdigest()


def encrypt_invoice(key: bytes, invoice_id: str, plaintext: bytes) -> bytes:
    """Encrypt with AES-GCM. Return nonce + ciphertext (the ciphertext includes the 16-byte tag).

    - Use a new random 12-byte nonce every time (os.urandom).
    - Pass the invoice id as associated data, so a ciphertext cannot be moved to another invoice.
    """
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, invoice_id.encode())


def decrypt_invoice(key: bytes, invoice_id: str, blob: bytes) -> bytes:
    """Reverse encrypt_invoice. Raise cryptography.exceptions.InvalidTag if anything was changed."""
    nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ciphertext, invoice_id.encode())


def sign_invoice(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    """Sign the data with Ed25519. Return the 64-byte signature."""
    return private_key.sign(data)


def verify_invoice(public_key: Ed25519PublicKey, data: bytes, signature: bytes) -> bool:
    """Return True if the signature is valid for this data, False if not. Never raise."""
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def demo() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
    from harbor_ledger.data import INVOICES

    invoice = json.dumps(INVOICES["INV-2041"], sort_keys=True).encode()
    print(f"invoice INV-2041: {len(invoice)} bytes")
    print(f"SHA-256: {fingerprint(invoice)}")

    key = AESGCM.generate_key(bit_length=256)
    blob = encrypt_invoice(key, "INV-2041", invoice)
    again = encrypt_invoice(key, "INV-2041", invoice)
    print(f"\nAES-256-GCM: {len(blob)} bytes = 12 nonce + {len(invoice)} ciphertext + 16 tag")
    print(f"encrypting twice gives different bytes: {blob != again}")
    print(f"decrypts back to the invoice: {decrypt_invoice(key, 'INV-2041', blob) == invoice}")
    tampered = bytearray(blob)
    tampered[20] ^= 1
    for label, args in (("one bit flipped", (key, "INV-2041", bytes(tampered))),
                        ("moved to INV-2042", (key, "INV-2042", blob))):
        try:
            decrypt_invoice(*args)
            print(f"{label}: decrypted (this should not happen)")
        except InvalidTag:
            print(f"{label}: rejected (InvalidTag)")

    signer = Ed25519PrivateKey.generate()
    signature = sign_invoice(signer, invoice)
    print(f"\nEd25519 signature: {len(signature)} bytes")
    print(f"valid for the invoice: {verify_invoice(signer.public_key(), invoice, signature)}")
    changed = invoice.replace(b"4820.00", b"9820.00")
    print(f"valid for a changed invoice: {verify_invoice(signer.public_key(), changed, signature)}")


if __name__ == "__main__":
    try:
        demo()
    except NotImplementedError as exc:
        sys.exit(f"Not done yet: {exc}. Fill in the TODO functions in {Path(__file__).name}.")
