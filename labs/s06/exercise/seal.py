"""Exercise 6, part B: encrypt a file for someone's ML-KEM-768 public key.

Fill in the two functions marked TODO, then run:

    python3 labs/s06/exercise/seal.py      # inside `make shell`: see what your code does
    make check-s06                         # the checks for this exercise

The pattern is the one Harbor Ledger's backups use since lecture 6.4: KEM, then KDF, then AES-GCM.
Layout of a sealed blob (all lengths in bytes):

    ML-KEM-768 ciphertext (1088) | nonce (12) | AES-256-GCM ciphertext and tag (len(plaintext) + 16)
"""

from __future__ import annotations

import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_CIPHERTEXT_BYTES = 1088  # ML-KEM-768 (FIPS 203, table 3)
NONCE_BYTES = 12


def derive_key(shared_secret: bytes, context: bytes) -> bytes:
    """HKDF-SHA256, 32 bytes, no salt, info = context. (Done for you.)"""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared_secret)


def seal(public_key: MLKEM768PublicKey, plaintext: bytes, context: bytes) -> bytes:
    """Encrypt plaintext so that only the holder of the matching private key can read it.

    1. Encapsulate to public_key: you get (shared_secret, kem_ciphertext). Watch the order.
    2. key = derive_key(shared_secret, context).
    3. Encrypt with AES-256-GCM: a new random 12-byte nonce, and the context as associated data.
    4. Return kem_ciphertext + nonce + the AES-GCM output.
    """
    shared_secret, kem_ciphertext = public_key.encapsulate()   # secret first: never send it
    nonce = os.urandom(NONCE_BYTES)
    return kem_ciphertext + nonce + AESGCM(derive_key(shared_secret, context)).encrypt(nonce, plaintext, context)


def open_sealed(private_key: MLKEM768PrivateKey, blob: bytes, context: bytes) -> bytes:
    """Reverse seal. Raise cryptography.exceptions.InvalidTag if anything was changed, or if the key or the
    context is wrong. (Remember: decapsulate does not raise on a changed ciphertext. What catches it?)"""
    kem_ciphertext = blob[:KEM_CIPHERTEXT_BYTES]
    nonce = blob[KEM_CIPHERTEXT_BYTES:KEM_CIPHERTEXT_BYTES + NONCE_BYTES]
    body = blob[KEM_CIPHERTEXT_BYTES + NONCE_BYTES:]
    # A changed KEM ciphertext or a wrong key gives a different secret, so a different AES key: the tag check fails.
    shared_secret = private_key.decapsulate(kem_ciphertext)
    return AESGCM(derive_key(shared_secret, context)).decrypt(nonce, body, context)


def demo() -> None:
    receiver = MLKEM768PrivateKey.generate()
    invoice = b'{"amount": "4820.00", "id": "INV-2041"}'
    blob = seal(receiver.public_key(), invoice, b"INV-2041")
    print(f"sealed: {len(blob)} bytes = {KEM_CIPHERTEXT_BYTES} KEM ciphertext + {NONCE_BYTES} nonce "
          f"+ {len(invoice)} ciphertext + 16 tag")
    print(f"sealing twice gives different bytes: {blob != seal(receiver.public_key(), invoice, b'INV-2041')}")
    print(f"opens back to the invoice: {open_sealed(receiver, blob, b'INV-2041') == invoice}")
    changed = bytearray(blob)
    changed[100] ^= 1
    for label, args in (("one bit flipped in the KEM ciphertext", (receiver, bytes(changed), b"INV-2041")),
                        ("opened as INV-2042", (receiver, blob, b"INV-2042")),
                        ("someone else's private key", (MLKEM768PrivateKey.generate(), blob, b"INV-2041"))):
        try:
            open_sealed(*args)
            print(f"{label}: opened (this should not happen)")
        except InvalidTag:
            print(f"{label}: rejected (InvalidTag)")


if __name__ == "__main__":
    try:
        demo()
    except NotImplementedError as exc:
        sys.exit(f"Not done yet: {exc}. Fill in the TODO functions in {os.path.basename(__file__)}.")
