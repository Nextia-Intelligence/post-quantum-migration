"""Checks for exercise 8. Run: make check-s08"""

import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CHANGE = REPO / "labs/s08/cnsa/CHANGE.md"


# ---- Part A: the labs -------------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s08_answers.toml").read_text())


def norm(value):
    return value.strip().lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("negotiated_group", "X25519MLKEM768"),
    ("pinned_server_reply", "Hello Retry Request"),
    ("client_key_share_bytes", 1216),
    ("server_key_share_bytes", 1120),
    ("client_hello_segments_mtu_1500", 2),
    ("ssh_key_exchange", "mlkem768x25519-sha256"),
])
def test_lab_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the lab output"


# ---- Part B: the CNSA 2.0-style profile -------------------------------------------------------

def has_pqc_openssl() -> bool:
    out = subprocess.run(["openssl", "list", "-tls1_3", "-tls-groups"], capture_output=True, text=True) \
        if shutil.which("openssl") else None
    return bool(out) and "MLKEM1024" in out.stdout


@pytest.mark.skipif(not has_pqc_openssl(), reason="needs OpenSSL 3.5+ on PATH (run in the lab image)")
def test_profile_passes_every_check():
    out = subprocess.run([sys.executable, "labs/s08/cnsa/validate.py"], cwd=REPO, capture_output=True, text=True)
    failed = [line.strip() for line in out.stdout.splitlines() if " FAIL " in line]
    assert out.returncode == 0, "make lab-8.6 has failing checks:\n" + "\n".join(failed) + out.stderr


def test_change_record_is_filled_in():
    text = CHANGE.read_text()
    assert "TODO" not in text, "fill in every TODO in labs/s08/cnsa/CHANGE.md"
    assert re.search(r"11 of 11 checks pass", text), "paste the result line of make lab-8.6 under Validation"
