"""Encrypted backups of the invoice database.

Cryptography in this file (envelope encryption):
- A fresh random 128-bit data key per backup.
- The data is encrypted with AES-128-GCM (12-byte random nonce, 16-byte tag).
- The data key is wrapped (encrypted) with the backup RSA-2048 public key, RSA-OAEP with SHA-256.
- The backup header is bound to the ciphertext as associated data (AAD), so it cannot be swapped.

Backups are kept for ten years. Anyone who copies a backup file today and can later recover the
RSA private key from the public key can unwrap the data key and read every invoice.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import pki, state_dir
from .data import INVOICES, PAYMENTS

FORMAT = "harbor-backup-v1"
# CRYPTO: backup data encryption
DATA_CIPHER = "AES-128-GCM"
DATA_KEY_BITS = 128
NONCE_BYTES = 12
# CRYPTO: data-key wrapping
KEY_WRAP = "RSA-OAEP-SHA256"


def OAEP():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def create(out: Path | None = None, public_key=None, records: dict | None = None) -> Path:
    public_key = public_key or pki.load_public_key(pki.paths().backup_pub)
    records = records if records is not None else {"invoices": INVOICES, "payments": PAYMENTS}
    plaintext = json.dumps(records, sort_keys=True).encode()

    data_key = AESGCM.generate_key(bit_length=DATA_KEY_BITS)
    nonce = os.urandom(NONCE_BYTES)  # never reuse a nonce with the same key
    header = {"format": FORMAT, "cipher": DATA_CIPHER, "key_wrap": KEY_WRAP, "created": int(time.time())}
    aad = json.dumps(header, sort_keys=True).encode()
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, aad)
    wrapped_key = public_key.encrypt(data_key, OAEP())

    out = out or state_dir() / "backups" / f"ledger-{header['created']}.backup.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "header": header,
        "wrapped_key": _b64(wrapped_key),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }, indent=2) + "\n")
    return out


def restore(path: Path, private_key=None) -> dict:
    private_key = private_key or pki.load_private_key(pki.paths().backup_key)
    envelope = json.loads(path.read_text())
    header = envelope["header"]
    if header.get("format") != FORMAT or header.get("cipher") != DATA_CIPHER or header.get("key_wrap") != KEY_WRAP:
        raise ValueError(f"unsupported backup: {header}")
    data_key = private_key.decrypt(base64.b64decode(envelope["wrapped_key"]), OAEP())
    aad = json.dumps(header, sort_keys=True).encode()
    plaintext = AESGCM(data_key).decrypt(
        base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]), aad)
    return json.loads(plaintext)
