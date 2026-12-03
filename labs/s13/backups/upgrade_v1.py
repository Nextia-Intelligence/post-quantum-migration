"""The capstone's one-time job (section 13, backlog item 1): upgrade every v1 backup to v2, then delete it.

    python3 labs/s13/backups/upgrade_v1.py FILE...

In production this is `harbor backup upgrade`, run with the last release that still reads v1, on every bucket,
before the release without the v1 reader goes out. In the lab both happen at s13, so the v1 reader comes from
labs/s06/backup-migration/make_v1_backup.py (the code that left src/harbor_ledger/backups.py).

For each file: read it with the old RSA key, write a v2 backup next to it (AES-256-GCM, data key wrapped with
ML-KEM-768), restore the v2 copy with Harbor Ledger itself and compare the records, and only then delete the v1
file. A file that fails stays where it is, and the exit code is 1.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from harbor_ledger import backups  # noqa: E402

_spec = importlib.util.spec_from_file_location("make_v1_backup", REPO / "labs/s06/backup-migration/make_v1_backup.py")
v1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v1)


def upgrade(path: Path) -> Path:
    """v1 file -> v2 file next to it; the v1 file is deleted only after the v2 copy restores to the same records."""
    path = Path(path)
    records = v1.read_v1(path)
    name = path.name.replace(".v1.json", ".v2.json") if ".v1." in path.name else path.stem + ".v2.json"
    new = backups.create(path.with_name(name), records=records)
    if backups.restore(new) != records:
        new.unlink()
        raise ValueError(f"{new.name} does not restore to the records of {path.name}")
    path.unlink()
    return new


def main(files: list[str]) -> int:
    failed = 0
    for f in files:
        try:
            new = upgrade(Path(f))
            records = backups.restore(new)
            print(f"  {Path(f).name} -> {new.name}: {len(records['invoices'])} invoices, "
                  f"{len(records['payments'])} payments; the v2 copy restores, v1 file deleted")
        except Exception as exc:  # report every file, keep going
            failed += 1
            print(f"  {Path(f).name}: NOT upgraded ({exc.__class__.__name__}: {exc}); the v1 file stays")
    print(f"  {len(files) - failed} upgraded, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
