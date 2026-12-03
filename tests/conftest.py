"""Every test run gets its own fresh keys in a temporary folder (never your state/)."""

import os
import shutil
import tempfile

import pytest

_STATE = tempfile.mkdtemp(prefix="harbor-test-")
os.environ["HARBOR_STATE"] = _STATE

from harbor_ledger import pki  # noqa: E402  (must come after HARBOR_STATE is set)


@pytest.fixture(scope="session", autouse=True)
def lab_keys():
    p = pki.setup()
    yield p
    shutil.rmtree(_STATE, ignore_errors=True)


def has_pqc_openssl() -> bool:
    if not shutil.which("openssl"):
        return False
    import subprocess
    out = subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True)
    return "ML-KEM-768" in out.stdout


needs_pqc_openssl = pytest.mark.skipif(not has_pqc_openssl(), reason="needs OpenSSL 3.5+ on PATH (run in the lab image)")
