"""Lab 5.9 prints the sizes the lecture shows, and openssl speed output can be read."""

import importlib.util
import os
import subprocess
from pathlib import Path

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]


def load_lab():
    spec = importlib.util.spec_from_file_location("sizes_speed", REPO / "labs/s05/sizes_speed.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    return lab


@needs_pqc_openssl
def test_sizes_match_the_standards():
    out = subprocess.run(["python3", "labs/s05/sizes_speed.py", "--sizes-only"], cwd=REPO, capture_output=True, text=True,
                         env=os.environ.copy())
    assert out.returncode == 0, out.stderr
    rows = {line[:20].strip(): line[20:].split() for line in out.stdout.splitlines() if line[:1].isalpha()}
    assert rows["X25519"] == ["32", "32", "32"]
    assert rows["ML-KEM-768"] == ["1,184", "1,088", "32"]           # FIPS 203, table 3
    assert rows["Ed25519"] == ["32", "64"]
    assert rows["ML-DSA-65"] == ["1,952", "3,309"]                  # FIPS 204, table 2
    assert rows["SLH-DSA-SHA2-128s"] == ["32", "7,856"]             # FIPS 205, table 2
    assert rows["SLH-DSA-SHA2-128f"] == ["32", "17,088"]
    assert rows["ECDSA P-256"][0] == "65"


@needs_pqc_openssl
def test_speed_rows_are_read(tmp_path):
    nums = load_lab().speed_row("ML-KEM-768", 1, tmp_path)
    assert len(nums) == 3 and all(n > 0 for n in nums)
