"""Write a backup exactly the way Harbor Ledger did before section 6 (harbor-backup-v1), to test old backups.

    python3 labs/s06/backup-migration/make_v1_backup.py OUT.json

This is the section 5 `backups.create`, kept only for the lab and the tests: AES-128-GCM, data key wrapped with
the RSA-2048 backup key (OAEP, SHA-256). Harbor Ledger itself no longer writes this format; it only reads it.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from harbor_ledger import backups, pki  # noqa: E402
from harbor_ledger.data import INVOICES, PAYMENTS  # noqa: E402


def create_v1(out: Path, public_key=None, records: dict | None = None) -> Path:
    public_key = public_key or pki.load_public_key(pki.paths().backup_pub)
    records = records if records is not None else {"invoices": INVOICES, "payments": PAYMENTS}
    plaintext = json.dumps(records, sort_keys=True).encode()
    data_key = AESGCM.generate_key(bit_length=128)
    nonce = os.urandom(12)
    header = {"format": backups.V1_FORMAT, "cipher": backups.V1_DATA_CIPHER, "key_wrap": backups.V1_KEY_WRAP,
              "created": int(time.time())}
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, json.dumps(header, sort_keys=True).encode())
    wrapped_key = public_key.encrypt(data_key, backups.OAEP())
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "header": header,
        "wrapped_key": base64.b64encode(wrapped_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
    }, indent=2) + "\n")
    return out


if __name__ == "__main__":
    pki.setup()
    print(create_v1(Path(sys.argv[1])))
