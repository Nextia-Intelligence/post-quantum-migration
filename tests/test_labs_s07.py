"""The section 7 labs run and print what the lectures show."""

import importlib.util
import os
import subprocess
from pathlib import Path

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]


def run(*cmd, ok=True):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    if ok:
        assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


@needs_pqc_openssl
def test_lab_7_1_cli_and_python():
    out = run("bash", "labs/s07/mldsa/mldsa_cli.sh")
    assert "signature: 3309 bytes" in out
    assert "Signature Verified Successfully" in out and "Signature Verification Failure" in out
    assert "different bytes" in out
    assert "Explicit digest not supported for ML-DSA operations" in out
    for row in (["ML-DSA-44", "1312", "2420"], ["ML-DSA-65", "1952", "3309"], ["ML-DSA-87", "2592", "4627"]):
        assert any(line.split() == row for line in out.splitlines()), row     # FIPS 204, table 2
    out = run("python3", "labs/s07/mldsa/mldsa_python.py")
    assert "OpenSSL's signature, checked in Python: True" in out
    assert "Signature Verified Successfully" in out
    assert "valid without a context:       False" in out


@needs_pqc_openssl
def test_lab_7_2_pki_and_handshakes():
    out = run("bash", "labs/s07/pq-pki/pq_pki.sh")
    assert "Signature Algorithm: ML-DSA-65" in out
    assert "pq-api.crt: OK" in out and "pq-api-via-int.crt: OK" in out
    assert out.count("Verify return code: 0 (ok)") == 3
    assert "mldsa65" in out


def test_lab_7_3_tokens():
    out = run("python3", "labs/s07/tokens/tokens_lab.py")
    assert '"alg":"ML-DSA-65"' in out
    assert "signature  3,309 bytes -> 4,412 characters" in out
    assert "does NOT fit in 4,096 bytes (ML-DSA-65)" in out
    assert out.count("accepted") >= 2 and "rejected: unexpected algorithm 'none'" in out


def test_manifest_exercise_imports():
    spec = importlib.util.spec_from_file_location("manifest", REPO / "labs/s07/exercise/manifest.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    assert lab.make_manifest([]) == b'{"files":{}}'


@needs_pqc_openssl
def test_lab_7_4_release_signing_until_the_exercise():
    out = run("bash", "labs/s07/release-signing/release_lab.sh", ok=False)
    assert "(3309 bytes, ML-DSA-65)" in out and "(384 bytes, RSA-3072 PSS SHA-256, legacy)" in out
    assert out.count("Signature Verified Successfully") == 1 and "Signature Verification Failure" in out
    assert "BAD SIGNATURE" in out
    assert "release-signing.crt: OK" in out
    assert "SLH-DSA-SHA2-128s signature in the certificate: 7856 bytes" in out
    assert "== 6. Your code" in out
