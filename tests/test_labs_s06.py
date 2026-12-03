"""The section 6 labs run and print what the lectures show."""

import importlib.util
import os
import subprocess
from pathlib import Path

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


@needs_pqc_openssl
def test_lab_6_1_openssl_cli():
    out = run("bash", "labs/s06/mlkem-cli/mlkem_cli.sh")
    assert "the two secrets match" in out
    assert "ciphertext.bin          -   1088" in out
    assert "sender.secret           -     32" in out
    assert "implicit rejection" in out
    assert "receiver.key: ValueError" in out and "unexpected tag" in out    # the seed+expanded gotcha
    assert "seed-only.key: loaded MLKEM768PrivateKey" in out
    assert "the converted key is the same key: same secret" in out


@needs_pqc_openssl
def test_lab_6_2_python():
    out = run("python3", "labs/s06/mlkem-python/mlkem_python.py")
    assert "public key:     1184 bytes" in out and "ciphertext:     1088 bytes" in out
    assert "private_bytes_raw(): 64 bytes" in out
    assert "1206 bytes = 1184 + 22" in out and "the raw 1184 bytes alone: ValueError" in out
    assert "one bit changed: no exception, same secret: False" in out
    assert "same secret as the CLI: True" in out and "same secret as Python: True" in out


@needs_pqc_openssl
def test_lab_6_3_hybrid():
    out = run("python3", "labs/s06/hybrid/hybrid_demo.py")
    assert "X25519MLKEM768" in out
    assert "= 1216 bytes" in out and "= 1120 bytes" in out and "= 64 bytes" in out
    assert "client and server have the same 64 bytes: True" in out
    assert out.count("-> right key: False") == 2


def test_hybrid_layout_is_mlkem_first():
    spec = importlib.util.spec_from_file_location("hybrid_demo", REPO / "labs/s06/hybrid/hybrid_demo.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    keys, share = lab.client_hello()
    assert share[:1184] == keys[0].public_key().public_bytes_raw()        # RFC 10024: ML-KEM first for X25519MLKEM768
    server_share, secret = lab.server_hello(share)
    assert secret[:32] == keys[0].decapsulate(server_share[:1088])


@needs_pqc_openssl
def test_lab_6_4_backup_migration():
    out = run("bash", "labs/s06/backup-migration/migrate.sh")
    # Section 13 removed the v1 reader; the lab says so and where to run it as recorded (tags s06 to s12).
    assert "git checkout s06-solution" in out and "refuses v1 files now" in out


def test_exercise_file_imports():
    spec = importlib.util.spec_from_file_location("seal", REPO / "labs/s06/exercise/seal.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    assert len(lab.derive_key(bytes(32), b"x")) == 32
