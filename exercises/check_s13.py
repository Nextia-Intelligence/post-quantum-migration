"""Checks for exercise 13. Run: make check-s13"""

import datetime as dt
import importlib.util
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("crypto_check", REPO / "scripts/crypto_check.py")
crypto_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crypto_check)


# ---- Part A: the capstone ---------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s13_answers.toml").read_text())


def norm(value):
    return value.strip().strip("'\"").lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("upgraded_backups", 3),
    ("still_rsa_wrapped", "copy-taken-earlier.v1.json"),
    ("es256_rejected_because", "unexpected algorithm 'ES256'"),
    ("early_retire_blocked_by", "api-client.crt"),
    ("failed_calls", 0),
    ("phase3_host_key_algorithm", "ssh-mldsa44-ed25519"),
    ("earliest_review", "release-rsa-signature"),
    ("quantum_vulnerable_left", 3),
])
def test_capstone_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the output"


# ---- Part B: review_due -----------------------------------------------------------------------

def entry(id_, review=None, expires=dt.date(2027, 12, 31)):
    e = {"id": id_, "expires": expires, "uses": ["ECDH"]}
    if review:
        e["review"] = review
    return e


ENTRIES = [entry("x25519-fallback", dt.date(2027, 6, 30)), entry("release-rsa-signature", dt.date(2027, 3, 31)),
           entry("api-cert-ecdsa", dt.date(2027, 6, 30))]


@pytest.mark.parametrize("today, expected", [
    (dt.date(2026, 12, 3), []),
    (dt.date(2027, 3, 30), []),
    (dt.date(2027, 3, 31), ["release-rsa-signature"]),                       # the review day itself is due
    (dt.date(2027, 6, 30), ["release-rsa-signature", "api-cert-ecdsa", "x25519-fallback"]),
])
def test_review_due(today, expected):
    assert [e["id"] for e in crypto_check.review_due(ENTRIES, today)] == expected


def test_an_entry_without_a_review_date_is_always_due_and_first():
    due = crypto_check.review_due(ENTRIES + [entry("partner-sftp-rsa")], dt.date(2027, 4, 1))
    assert [e["id"] for e in due] == ["partner-sftp-rsa", "release-rsa-signature"]


def test_review_due_is_a_note_not_a_failure():
    r = crypto_check.run(REPO, REPO / "config/crypto-policy.toml", REPO / "config/crypto-rules.toml", dt.date(2027, 4, 1))
    assert r.failures == 0
    assert "  note    legacy release-rsa-signature: review due since 2027-03-31" in r.lines
