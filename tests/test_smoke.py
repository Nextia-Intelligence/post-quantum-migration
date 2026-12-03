"""The post-quantum building blocks the later sections need are present."""

import os
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]


def test_python_mlkem768_round_trip():
    key = mlkem.MLKEM768PrivateKey.generate()
    secret, ct = key.public_key().encapsulate()
    assert len(secret) == 32 and len(ct) == 1088
    assert key.decapsulate(ct) == secret


def test_python_mldsa65_sign_verify():
    key = mldsa.MLDSA65PrivateKey.generate()
    sig = key.sign(b"INV-2041")
    assert len(sig) == 3309
    key.public_key().verify(sig, b"INV-2041")


@needs_pqc_openssl
def test_smoke_script(tmp_path):
    out = subprocess.run(["bash", str(REPO / "scripts" / "smoke.sh")], cwd=REPO, capture_output=True, text=True,
                         env={**os.environ, "SMOKE_DIR": str(tmp_path / "smoke")})
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Python and the OpenSSL CLI agree on the shared secret" in out.stdout
