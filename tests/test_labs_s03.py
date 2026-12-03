"""The section 3 labs run and print what the lectures show."""

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


@needs_pqc_openssl
def test_openssl_basics():
    out = run("bash", "labs/s03/crypto-basics/openssl_basics.sh")
    assert '"amount": "9820.00"' in out           # CTR: a flipped bit changes the amount, no error
    assert "AEAD ciphers not supported" in out
    assert "Verified OK" in out and "Verification failure" in out
    assert "Signature Verified Successfully" in out
    assert "api-server.crt: OK" in out


can_capture = shutil.which("tshark") and shutil.which("tcpdump") and hasattr(os, "geteuid") and os.geteuid() == 0


@pytest.mark.skipif(not can_capture, reason="needs tshark, tcpdump and root (run in the lab image)")
def test_handshake_capture():
    out = run("bash", "labs/s03/tls-handshake/capture.sh")
    assert "1. client -> server  Client Hello" in out
    assert "key share: x25519, 32 bytes" in out
    assert "cipher suite chosen: TLS_AES_256_GCM_SHA384" in out
    assert "signature algorithm: ecdsa_secp256r1_sha256" in out
    assert "every handshake message is encrypted" in out


def test_crypto_lab_imports_and_has_the_example():
    spec = importlib.util.spec_from_file_location("crypto_lab", REPO / "labs/s03/crypto-basics/crypto_lab.py")
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    assert len(lab.fingerprint(b"INV-2041")) == 64
