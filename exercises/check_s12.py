"""Checks for exercise 12. Run: make check-s12"""

import importlib.util
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("rollout_report", REPO / "scripts/rollout_report.py")
rollout_report = importlib.util.module_from_spec(spec)
sys.modules["rollout_report"] = rollout_report  # dataclasses look their module up here
spec.loader.exec_module(rollout_report)
Counts = rollout_report.Counts


# ---- Part A: the labs -------------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s12_answers.toml").read_text())


def norm(value):
    return value.strip().strip("'\"").lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("first_in_backlog", "backup-v1-restore"),
    ("internal_mtls_score", 5),
    ("bookworm_python_openssl", "3.0.22"),
    ("canary_failures", 4),
    ("canary_error", "NO_SUITABLE_KEY_SHARE"),
    ("strict_client_group", "SecP384r1MLKEM1024"),
])
def test_lab_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the lab output"


# ---- Part B: verdict --------------------------------------------------------------------------

def c(connections, failed):
    return Counts(connections=connections, failed=failed)


@pytest.mark.parametrize("stable, canary, expected", [
    (c(36, 0), c(12, 4), "roll back"),           # lab 12.3, step 2
    (c(36, 0), c(12, 0), "ramp up"),             # lab 12.3, step 4
    (c(36, 0), c(9, 3), "wait"),                 # too few connections in the canary to judge
    (c(36, 0), c(0, 0), "wait"),
    (c(200, 4), c(100, 3), "ramp up"),           # 3.0% is not more than 1 point above 2.0%
    (c(200, 4), c(100, 4), "roll back"),         # 4.0% is
    (c(0, 0), c(48, 0), "ramp up"),              # at 100% there is no stable traffic left
])
def test_verdict(stable, canary, expected):
    assert rollout_report.verdict(stable, canary) == expected


def test_min_connections_can_be_changed():
    assert rollout_report.verdict(c(36, 0), c(12, 0), min_connections=20) == "wait"


def test_the_report_prints_the_verdict():
    log = ["[api] GET /health -> 200 (TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768) rollout=stable"] * 30 + \
          ["[api] GET /health -> 200 (TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768) rollout=canary"] * 8 + \
          ["[api] handshake failed from 127.0.0.1: SSLError: [SSL: NO_SUITABLE_KEY_SHARE] no suitable key share "
           "(_ssl.c:1029) rollout=canary"] * 4
    assert "verdict: roll back" in rollout_report.report(log)
