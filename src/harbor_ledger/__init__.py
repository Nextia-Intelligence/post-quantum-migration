"""Harbor Ledger: a small invoicing service that keeps invoices and payment records for ten years.

This is the starting point of the course: classical cryptography everywhere. Each module that uses
cryptography starts with a block called "Cryptography in this file", and every choice is marked
with a `CRYPTO:` comment, so `grep -rn "CRYPTO:" src ssh` lists them all.
"""

from pathlib import Path
import os

__version__ = "1.4.0"

REPO_ROOT = Path(__file__).resolve().parents[2]


def state_dir() -> Path:
    """Where keys, certificates, backups and captures live. Never committed to Git."""
    return Path(os.environ.get("HARBOR_STATE", REPO_ROOT / "state"))
