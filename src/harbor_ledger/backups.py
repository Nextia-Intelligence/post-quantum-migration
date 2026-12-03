"""Encrypted backups of the invoice database.

Cryptography in this file (envelope encryption), format harbor-backup-v2 (section 6):
- A fresh random 256-bit data key per backup.
- The data is encrypted with AES-256-GCM (12-byte random nonce, 16-byte tag).
- The data key is wrapped for the backup ML-KEM-768 public key: ML-KEM encapsulation gives a 32-byte shared
  secret and a 1088-byte ciphertext; HKDF-SHA256 turns the secret into a key-encryption key (KEK); AES key wrap
  (RFC 3394) encrypts the data key with the KEK. The same pattern as KEMRecipientInfo in CMS (RFC 9629).
- The backup header is bound to the ciphertext as associated data (AAD), so it cannot be swapped.

Backups are kept for ten years, so a copy taken today must stay secret for ten years: that is why the key
wrapping moved from RSA to ML-KEM first.

Old backups (harbor-backup-v1: AES-128-GCM, data key wrapped with RSA-2048 OAEP) can still be restored with the
old RSA key. New backups are always v2. `upgrade` rewrites an old backup as v2.

Since section 11, config/crypto-policy.toml says which format is written (backups.write) and which formats are
still read (backups.read). The formats themselves are fixed: a format name in the header always means the same
algorithms, which is what lets a backup from 2026 restore in 2036.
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
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from . import crypto_policy, pki, state_dir
from .data import INVOICES, PAYMENTS

# CRYPTO: the format of new backups: policy backups.write (the only writable format is v2, below)
FORMAT = crypto_policy.POLICY["backups"]["write"]
# CRYPTO: backup data encryption
DATA_CIPHER = "AES-256-GCM"
DATA_KEY_BITS = 256
NONCE_BYTES = 12
# CRYPTO: data-key wrapping (KEM, then KDF, then AES key wrap)
KEY_WRAP = "ML-KEM-768+HKDF-SHA256+AES-KW"
# CRYPTO: KDF label, so this shared secret can never be confused with a key for anything else
KEK_INFO = b"harbor-backup-v2 key-encryption key"

# The format before section 6. Read-only: kept so that ten years of old backups can still be restored.
V1_FORMAT = "harbor-backup-v1"
# CRYPTO: legacy backup data encryption (read only)
V1_DATA_CIPHER = "AES-128-GCM"
# CRYPTO: legacy data-key wrapping (read only)
V1_KEY_WRAP = "RSA-OAEP-SHA256"


def OAEP():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(envelope: dict, field: str) -> bytes:
    return base64.b64decode(envelope[field])


def _aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True).encode()


def _kek(shared_secret: bytes) -> bytes:
    """Key-encryption key from the ML-KEM shared secret: HKDF-SHA256, 32 bytes, with our own label."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KEK_INFO).derive(shared_secret)


def wrap_data_key(public_key, data_key: bytes) -> tuple[bytes, bytes]:
    """Return (kem_ciphertext, wrapped_key). Only the public key is needed: backups run without the private key."""
    shared_secret, kem_ciphertext = public_key.encapsulate()
    return kem_ciphertext, aes_key_wrap(_kek(shared_secret), data_key)


def unwrap_data_key(private_key, kem_ciphertext: bytes, wrapped_key: bytes) -> bytes:
    """Reverse wrap_data_key. A changed KEM ciphertext gives a different secret (ML-KEM does not raise), so the
    AES key unwrap fails with InvalidUnwrap."""
    shared_secret = private_key.decapsulate(kem_ciphertext)
    return aes_key_unwrap(_kek(shared_secret), wrapped_key)


def _write(envelope: dict, out: Path | None) -> Path:
    out = out or state_dir() / "backups" / f"ledger-{envelope['header']['created']}.backup.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(envelope, indent=2) + "\n")
    return out


def create(out: Path | None = None, public_key=None, records: dict | None = None) -> Path:
    public_key = public_key or pki.load_public_key(pki.paths().backup_kem_pub)
    records = records if records is not None else {"invoices": INVOICES, "payments": PAYMENTS}
    plaintext = json.dumps(records, sort_keys=True).encode()

    data_key = AESGCM.generate_key(bit_length=DATA_KEY_BITS)
    nonce = os.urandom(NONCE_BYTES)  # never reuse a nonce with the same key
    header = {"format": FORMAT, "cipher": DATA_CIPHER, "key_wrap": KEY_WRAP, "created": int(time.time())}
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, _aad(header))
    kem_ciphertext, wrapped_key = wrap_data_key(public_key, data_key)

    return _write({
        "header": header,
        "kem_ciphertext": _b64(kem_ciphertext),
        "wrapped_key": _b64(wrapped_key),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }, out)


# CRYPTO: the formats still read: policy backups.read
READ_FORMATS = tuple(crypto_policy.POLICY["backups"]["read"])


def restore(path: Path, private_key=None, *, rsa_private_key=None) -> dict:
    """Restore a v2 backup (ML-KEM key) or an old v1 backup (RSA key). Any other header is refused, and so is a
    format the policy no longer reads (backups.read)."""
    envelope = json.loads(Path(path).read_text())
    header = envelope["header"]
    if header.get("format") not in READ_FORMATS:
        raise ValueError(f"unsupported backup: {header} (formats read: {', '.join(READ_FORMATS)})")
    expected = {"format": header.get("format"), "cipher": header.get("cipher"), "key_wrap": header.get("key_wrap")}
    if expected == {"format": FORMAT, "cipher": DATA_CIPHER, "key_wrap": KEY_WRAP}:
        private_key = private_key or pki.load_private_key(pki.paths().backup_kem_key)
        data_key = unwrap_data_key(private_key, _unb64(envelope, "kem_ciphertext"), _unb64(envelope, "wrapped_key"))
    elif expected == {"format": V1_FORMAT, "cipher": V1_DATA_CIPHER, "key_wrap": V1_KEY_WRAP}:
        rsa_private_key = rsa_private_key or pki.load_private_key(pki.paths().backup_key)
        data_key = rsa_private_key.decrypt(_unb64(envelope, "wrapped_key"), OAEP())
    else:
        raise ValueError(f"unsupported backup: {header}")
    plaintext = AESGCM(data_key).decrypt(_unb64(envelope, "nonce"), _unb64(envelope, "ciphertext"), _aad(header))
    return json.loads(plaintext)


def upgrade(path: Path, out: Path | None = None) -> Path:
    """Rewrite any backup we can restore as a new v2 backup. Copies of the old file taken before stay RSA-wrapped."""
    return create(out, records=restore(path))
