"""The capstone (section 13): the four labs run and print what the lectures show, and the internal CA rotation
refuses the unsafe orders."""

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa

from conftest import needs_pqc_openssl
from harbor_ledger import pki, rotation

REPO = Path(__file__).resolve().parents[1]
is_root = hasattr(os, "geteuid") and os.geteuid() == 0


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


# ---- the four backlog items -----------------------------------------------------------------------------------

def test_capstone_backups():
    out = run("bash", "labs/s13/backups.sh")
    assert out.count("harbor-backup-v1   AES-128-GCM") >= 3 and "3 upgraded, 0 failed" in out
    assert out.count("(harbor-backup-v2)") == 3 and "v1 files left in the bucket: 0" in out
    assert "restore refused: unsupported backup format 'harbor-backup-v1' (formats read: harbor-backup-v2)" in out


def test_capstone_tokens():
    out = run("bash", "labs/s13/tokens.sh")
    assert "tokens.accept            ML-DSA-65\n" in out
    assert "token rejected: unexpected algorithm 'ES256'" in out
    assert '"sub": "ana.costa@harborledger.example"' in out and "jwt-es256" not in out


@needs_pqc_openssl
def test_capstone_mtls_rotates_without_a_failed_call():
    out = run("bash", "labs/s13/mtls.sh")
    before, after = out.split("== 1. Publish")
    assert "Peer signature type rsa_pss_rsae_sha256" in before and "harbor-api (RSA-2048)" in before
    assert "refused: api-client.crt still comes from the old CA" in after
    assert "retired from the internal trust bundle: Harbor Ledger Internal CA, RSA-2048" in after
    assert "unable to get local issuer certificate" in after          # the kept RSA client certificate
    verify = after.split("== 5. Verify")[1]
    assert "failed: 0" in verify and "Peer signature type mldsa65" in verify and "harbor-api (ML-DSA-65)" in verify


@pytest.mark.skipif(not (is_root and shutil.which("sshd")), reason="needs root and sshd (run in the lab image)")
def test_capstone_ssh():
    out = run("bash", "labs/s13/ssh.sh")
    phase3 = out.split("-- Phase 3")[1]
    assert "Learned new hostkey: MLDSA44-ED25519" in out
    assert "kex: host key algorithm: ssh-mldsa44-ed25519" in phase3 and "Removed ED25519 key" in phase3
    assert "Accepted publickey for harbor-admin from 127.0.0.1 ssh2: MLDSA44-ED25519" in phase3
    assert "Permission denied (publickey)" in phase3 and "known_hosts: ssh-mldsa44-ed25519" in phase3


# ---- the internal CA rotation (rotation.py) ------------------------------------------------------------------

@pytest.fixture
def old_chain(tmp_path, monkeypatch):
    """A state/ with the RSA-2048 internal chain of s12 (labs/s13/mtls/before.py)."""
    monkeypatch.setenv("HARBOR_STATE", str(tmp_path))
    spec = importlib.util.spec_from_file_location("before", REPO / "labs/s13/mtls/before.py")
    before = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(before)
    before.main()
    return pki.paths(tmp_path)


def test_publish_switch_retire(old_chain):
    p = old_chain
    assert rotation.publish_internal_ca(p)[1] == "Harbor Ledger Internal CA (ML-DSA-65), ML-DSA-65"
    assert len(pki.internal_trust(p.root)) == 2
    with pytest.raises(rotation.RotationError, match="already has two CAs"):
        rotation.publish_internal_ca(p)
    rotation.rotate_internal_cert("payments-cert", p)
    with pytest.raises(rotation.RotationError, match="api-client.crt still comes from the old CA"):
        rotation.retire_internal_ca(p)
    old, new = rotation.rotate_internal_cert("api-client-cert", p)
    assert old.startswith("RSA-2048, issued by Harbor Ledger Internal CA") and new.startswith("ML-DSA-65")
    assert (p.pki / "api-client.previous.crt").exists()
    assert rotation.retire_internal_ca(p) == ["Harbor Ledger Internal CA, RSA-2048"]
    assert pki.internal_trust(p.root) == ["Harbor Ledger Internal CA (ML-DSA-65)"]
    assert not (p.pki / "api-client.previous.crt").exists()
    ca = x509.load_pem_x509_certificate(p.internal_ca_cert.read_bytes())
    for cert in (p.payments_cert, p.api_client_cert):
        c = x509.load_pem_x509_certificate(cert.read_bytes())
        assert isinstance(c.public_key(), mldsa.MLDSA65PublicKey)
        c.verify_directly_issued_by(ca)
    with pytest.raises(rotation.RotationError, match="nothing to retire"):
        rotation.retire_internal_ca(p)


def test_a_state_from_before_section_13_has_no_internal_ca_key(old_chain):
    with pytest.raises(rotation.RotationError, match="run harbor keys publish internal-ca"):
        rotation.rotate_internal_cert("payments-cert", old_chain)


# ---- the CBOM check -------------------------------------------------------------------------------------------

def test_cbom_summary_maps_every_quantum_vulnerable_algorithm(tmp_path, monkeypatch):
    def alg(name, lvl):
        return {"bom-ref": f"crypto/algorithm/{name.lower()}", "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"nistQuantumSecurityLevel": lvl}}}
    spec = importlib.util.spec_from_file_location("cbom_summary", REPO / "labs/s13/cbom_summary.py")
    summary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(summary)
    (tmp_path / "cbom").mkdir()
    for d in ("config", "labs/s12/backlog"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
    shutil.copy(REPO / "config/crypto-rules.toml", tmp_path / "config")
    shutil.copy(REPO / "labs/s12/backlog/factors.toml", tmp_path / "labs/s12/backlog")
    doc = {"metadata": {"component": {"name": "harbor-ledger", "version": "2.0.0"}},
           "components": [alg("ML-KEM-768", 3), alg("X25519", 0), alg("RSA-PSS", 0), alg("ecdsa-with-SHA256", 0)]}
    (tmp_path / "cbom/harbor-ledger.cdx.json").write_text(json.dumps(doc))
    monkeypatch.setattr(summary, "REPO", tmp_path)
    assert summary.main() == 0
    doc["components"].append(alg("RSA-OAEP", 0))                 # the v1 backup key wrap, back again
    (tmp_path / "cbom/harbor-ledger.cdx.json").write_text(json.dumps(doc))
    assert summary.main() == 1
