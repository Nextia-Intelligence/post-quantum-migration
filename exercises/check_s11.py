"""Checks for exercise 11. Run: make check-s11"""

import datetime as dt
import importlib.util
import shutil
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("crypto_check", REPO / "scripts/crypto_check.py")
crypto_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crypto_check)


# ---- Part A: the labs -------------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s11_answers.toml").read_text())


def norm(value):
    return value.strip().strip("'\"").lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("mldsa87_token_signature_bytes", 4627),
    ("old_policy_server_says", "unexpected algorithm 'ML-DSA-87'"),
    ("legacy_entries_in_use", 7),
    ("first_legacy_expiry", "es256-transition"),
    ("old_root_client_gets", "mldsa65"),
    ("old_root_client_verifies", False),
    ("learned_host_key_type", "ssh-mldsa44-ed25519"),
])
def test_lab_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the lab output"


# ---- Part B: check_ssh_kex --------------------------------------------------------------------

BASE = "Port 2222\nHostKey /tmp/harbor-ssh/ssh_host_ed25519_key\nPasswordAuthentication no\n"


@pytest.mark.parametrize("line", [
    "",
    "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
    "KexAlgorithms sntrup761x25519-sha512,curve25519-sha256",
    "KexAlgorithms mlkem768nistp256-sha256",
    "# KexAlgorithms curve25519-sha256",
    "KexAlgorithms +diffie-hellman-group14-sha256",
    "KexAlgorithms -curve25519-sha256",
    "KexAlgorithms ^mlkem768x25519-sha256",
])
def test_post_quantum_first_is_fine(line):
    assert crypto_check.check_ssh_kex(BASE + line + "\n") == []


@pytest.mark.parametrize("line, name", [
    ("KexAlgorithms curve25519-sha256", "curve25519-sha256"),
    ("KexAlgorithms curve25519-sha256,mlkem768x25519-sha256", "curve25519-sha256"),
    ("kexalgorithms ecdh-sha2-nistp384", "ecdh-sha2-nistp384"),
    ("  KexAlgorithms   diffie-hellman-group16-sha512", "diffie-hellman-group16-sha512"),
    ("KexAlgorithms ^curve25519-sha256,mlkem768x25519-sha256", "curve25519-sha256"),
])
def test_classical_first_is_a_problem(line, name):
    problems = crypto_check.check_ssh_kex(BASE + line + "\n")
    assert len(problems) == 1, f"{line!r}: expected one problem, got {problems}"
    assert name in problems[0], f"name the algorithm that comes first: {name}"


def test_harbor_ledger_passes_and_a_pin_fails(tmp_path):
    today = dt.date(2026, 12, 3)
    r = crypto_check.run(REPO, REPO / "config/crypto-policy.toml", REPO / "config/crypto-rules.toml", today)
    assert r.failures == 0, "\n".join(r.lines)
    for part in ("config", "src", "ssh", "scripts"):
        shutil.copytree(REPO / part, tmp_path / part, ignore=shutil.ignore_patterns("__pycache__"))
    sshd = tmp_path / "ssh/sshd_config"
    sshd.write_text(sshd.read_text() + "KexAlgorithms curve25519-sha256\n")
    r = crypto_check.run(tmp_path, tmp_path / "config/crypto-policy.toml", tmp_path / "config/crypto-rules.toml", today)
    assert r.failures == 1 and any("key exchange" in line for line in r.lines)
