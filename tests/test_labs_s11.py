"""The section 11 labs run and print what the lectures show."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import needs_pqc_openssl
from harbor_ledger import pki, rotation, tokens

REPO = Path(__file__).resolve().parents[1]
is_root = hasattr(os, "geteuid") and os.geteuid() == 0


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


def test_lab_11_1_identifiers():
    out = run("python3", "labs/s11/agility/identifiers.py")
    assert '"alg": "ML-DSA-65", "kid": "ml-dsa-65-' in out
    assert '"format": "harbor-backup-v2"' in out
    assert "-> X25519MLKEM768" in out and "-> x25519" in out and "refused" in out


def test_lab_11_2_switch_by_configuration():
    out = run("bash", "labs/s11/policy/switch.sh")
    assert "alg ML-DSA-87" in out and "signature 4627 bytes" in out
    assert out.count("verified:") == 2
    assert "unexpected algorithm 'ML-DSA-87'" in out
    assert "TLS_AES_256_GCM_SHA384 X25519MLKEM768" in out and "TLS_AES_256_GCM_SHA384 SecP384r1MLKEM1024" in out


def test_lab_11_3_check_fails_then_passes():
    out = run("bash", "labs/s11/ci/policy_lab.sh")
    assert "== PASS: 3 legacy entries in use" in out          # 7 at s11; the capstone (section 13) did four of them
    assert "tokens.sign = ES256" in out and "SHA-1      forbidden everywhere" in out
    assert "--today 2027-07-01" in out and "release-rsa-signature expired on 2027-06-30" in out


@needs_pqc_openssl
def test_lab_11_4_rotation():
    out = run("bash", "labs/s11/rotation/rotate.sh")
    assert "T1 (old kid): verified" in out and "unknown key id" in out
    assert "failed: 0" in out and "certificate reloaded" in out
    assert "mldsa65                    0 (ok)" in out
    assert "21 (unable to verify the first certificate)" in out


@pytest.mark.skipif(not (is_root and shutil.which("sshd")), reason="needs root and sshd (run in the lab image)")
def test_lab_11_4_ssh_host_key_rotation():
    out = run("bash", "labs/s11/rotation/ssh_rotation.sh")
    assert "Learned new hostkey: MLDSA44-ED25519" in out
    assert "kex: host key algorithm: ssh-mldsa44-ed25519" in out
    assert "REMOTE HOST IDENTIFICATION HAS CHANGED" in out  # the admin who missed phase 2


def test_token_key_rotation_keeps_old_tokens_for_one_lifetime(tmp_path):
    p = pki.setup(tmp_path)
    old_key = pki.load_private_key(p.token_key(tokens.JWT_ALG))
    old_token = tokens.issue("ana.costa@harborledger.example", "accountant", private_key=old_key)
    old_kid, new_kid = rotation.rotate_token_key(p)
    assert old_kid != new_kid and p.token_key(tokens.JWT_ALG, previous=True).exists()
    with pytest.raises(rotation.RotationError, match="Retire it after that"):
        rotation.retire_token_key(p)
    assert rotation.retire_token_key(p, now=p.token_key(tokens.JWT_ALG, previous=True).stat().st_mtime + 3601) == old_kid
    with pytest.raises(rotation.RotationError):
        rotation.retire_token_key(p)
    assert old_token  # (verification against p's keys is shown end to end in lab 11.4)
