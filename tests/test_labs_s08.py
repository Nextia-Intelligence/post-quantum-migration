"""The section 8 labs run and print what the lectures show."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]
can_capture = shutil.which("tshark") and shutil.which("tcpdump") and hasattr(os, "geteuid") and os.geteuid() == 0
is_root = hasattr(os, "geteuid") and os.geteuid() == 0


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


@pytest.mark.skipif(not can_capture, reason="needs tshark, tcpdump and root (run in the lab image)")
def test_lab_8_1_groups_and_hello_retry_request():
    out = run("bash", "labs/s08/hybrid-tls/groups.sh")
    assert "Negotiated TLS1.3 group: X25519MLKEM768" in out
    assert "/ X25519MLKEM768 /" in out                      # curl
    assert "TLS: TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768" in out
    assert "Peer Temp Key: X25519" in out                   # the fallback
    assert "alert handshake failure" in out                 # P-256 only
    assert out.count("Hello Retry Request") == 1            # only the client with one key share


@pytest.mark.skipif(not can_capture, reason="needs tshark, tcpdump and root (run in the lab image)")
def test_lab_8_2_hybrid_key_shares():
    out = run("bash", "labs/s08/hybrid-tls/capture.sh")
    assert "key share: X25519MLKEM768, 1216 bytes" in out
    assert "key share: X25519MLKEM768, 1120 bytes" in out
    assert "signature algorithm: ecdsa_secp256r1_sha256" in out


@pytest.mark.skipif(not can_capture, reason="needs tshark, tcpdump and root (run in the lab image)")
def test_lab_8_4_client_hello_sizes():
    out = run("bash", "labs/s08/hello-size/measure.sh")
    rows = {line.split()[0]: line.split() for line in out.splitlines() if line.strip().startswith(("x25519 (", "X25519MLKEM768 (1216) +"))}
    assert rows["x25519"][-1] == "1"                        # fits in one segment
    assert rows["X25519MLKEM768"][-1] == "2"                # two key shares: two segments at MTU 1500
    assert "result: handshake complete" in out


@pytest.mark.skipif(not (is_root and shutil.which("sshd")), reason="needs root and sshd (run in the lab image)")
def test_lab_8_5_ssh():
    out = run("bash", "labs/s08/ssh/pq_keys.sh")
    assert "kex: algorithm: mlkem768x25519-sha256" in out
    assert "kex: host key algorithm: ssh-mldsa44-ed25519" in out
    assert "not using a post-quantum key exchange" not in out


@pytest.mark.skipif(not (is_root and shutil.which("sshd")), reason="needs root and sshd (run in the lab image)")
def test_ssh_demo_uses_post_quantum_key_exchange():
    out = run("bash", "scripts/ssh-demo.sh")
    assert "kex: algorithm: mlkem768x25519-sha256" in out
    assert "WARNING" not in out


@needs_pqc_openssl
def test_lab_8_6_validator_catches_a_web_profile(tmp_path):
    web = tmp_path / "web.cnf"
    web.write_text("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_module\n[ssl_module]\n"
                   "system_default = tls_profile\n[tls_profile]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\n")
    out = subprocess.run(["python3", "labs/s08/cnsa/validate.py", str(web)], cwd=REPO, capture_output=True, text=True)
    assert out.returncode == 1 and "FAIL" in out.stdout
