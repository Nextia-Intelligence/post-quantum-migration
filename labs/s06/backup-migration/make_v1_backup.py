"""Write a backup exactly the way Harbor Ledger did before section 6 (harbor-backup-v1), to test old backups.

    python3 labs/s06/backup-migration/make_v1_backup.py OUT.json

This is the section 5 `backups.create`, kept only for the labs and the tests: AES-128-GCM, data key wrapped with
the RSA-2048 backup key (OAEP, SHA-256). Harbor Ledger itself never writes this format again, and since section 13
it does not read it either: the capstone upgraded every v1 backup (labs/s13/backups.sh). So this file keeps its own
copy of the v1 format and its own RSA key (keys/backup-wrap-rsa2048.key, made here if it is missing).
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from harbor_ledger import pki  # noqa: E402
from harbor_ledger.data import INVOICES, PAYMENTS  # noqa: E402

# The v1 format: these three values in the header always meant these algorithms.
V1_FORMAT = "harbor-backup-v1"
V1_DATA_CIPHER = "AES-128-GCM"
V1_KEY_WRAP = "RSA-OAEP-SHA256"


def OAEP():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_key_path(root: Path | None = None) -> Path:
    return pki.paths(root).keys / "backup-wrap-rsa2048.key"


def rsa_key(root: Path | None = None):
    """The old RSA-2048 backup key: the one in state/keys if there is one (a state/ made before section 13), else
    a new one for the lab."""
    path = rsa_key_path(root)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        path.chmod(0o600)
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def create_v1(out: Path, public_key=None, records: dict | None = None, created: int | None = None) -> Path:
    public_key = public_key or rsa_key().public_key()
    records = records if records is not None else {"invoices": INVOICES, "payments": PAYMENTS}
    plaintext = json.dumps(records, sort_keys=True).encode()
    data_key = AESGCM.generate_key(bit_length=128)
    nonce = os.urandom(12)
    header = {"format": V1_FORMAT, "cipher": V1_DATA_CIPHER, "key_wrap": V1_KEY_WRAP,
              "created": int(time.time()) if created is None else created}
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, json.dumps(header, sort_keys=True).encode())
    wrapped_key = public_key.encrypt(data_key, OAEP())
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "header": header,
        "wrapped_key": base64.b64encode(wrapped_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }, indent=2) + "\n")
    return out


def read_v1(path: Path, private_key=None) -> dict:
    """Decrypt a v1 backup with the old RSA key: the reader Harbor Ledger had until section 13."""
    envelope = json.loads(Path(path).read_text())
    header = envelope["header"]
    if {k: header.get(k) for k in ("format", "cipher", "key_wrap")} != \
            {"format": V1_FORMAT, "cipher": V1_DATA_CIPHER, "key_wrap": V1_KEY_WRAP}:
        raise ValueError(f"not a v1 backup: {header}")
    private_key = private_key or rsa_key()
    data_key = private_key.decrypt(base64.b64decode(envelope["wrapped_key"]), OAEP())
    plaintext = AESGCM(data_key).decrypt(base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]),
                                         json.dumps(header, sort_keys=True).encode())
    return json.loads(plaintext)


if __name__ == "__main__":
    pki.setup()
    print(create_v1(Path(sys.argv[1])))
