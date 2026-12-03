"""The section 10 labs: scanners, the CBOM builder and the claim checker.

Tests that need a scanner (Semgrep, the CycloneDX library) are skipped in post-quantum-lab:1 and run in the
section 10 image: make test IMAGE=post-quantum-lab:2.
"""

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
has_cyclonedx = importlib.util.find_spec("cyclonedx") is not None


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout


def load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / f"labs/s10/{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_scan_deps_finds_the_openssl_inside_cryptography():
    out = run("python3", "labs/s10/scan_deps.py")
    assert "cryptography 51.0.0" in out and "OpenSSL 4." in out
    deps = json.loads((Path(os.environ["HARBOR_STATE"]) / "scan/deps.json").read_text())
    assert deps["system"]["python ssl module"].startswith("OpenSSL")


def test_verify_claims_flags_invented_and_misplaced_rows():
    out = run("python3", "labs/s10/verify_claims.py", "labs/s10/agent/answer.example.md")
    assert "== 8 rows" in out
    assert "NOT FOUND  src/harbor_ledger/tokens.py:16" in out          # "import jwt": not in the code
    assert "WRONG LINE src/harbor_ledger/webhooks.py:30" in out         # hmac.new is on another line


def test_verify_claims_flags_a_key_size_that_is_not_on_the_line(tmp_path):
    """A row whose evidence is on the right line but whose key size is not (ML-KEM-1024 claimed for a call that
    names no size). Built from the current source, so it holds whatever line the call is on."""
    evidence = "shared_secret, kem_ciphertext = public_key.encapsulate()"
    lines = (REPO / "src/harbor_ledger/backups.py").read_text().splitlines()
    line = next(i for i, text in enumerate(lines, 1) if evidence in text)
    answer = tmp_path / "answer.md"
    answer.write_text(f"| src/harbor_ledger/backups.py:{line} | ML-KEM-1024 | wraps the backup data key | `{evidence}` |\n")
    out = run("python3", "labs/s10/verify_claims.py", str(answer))
    assert f"CONFIRMED  src/harbor_ledger/backups.py:{line}" in out
    assert "check: 1024 is not on this line" in out


@pytest.mark.skipif(not shutil.which("semgrep"), reason="needs Semgrep (make test IMAGE=post-quantum-lab:2)")
def test_semgrep_rules_find_the_public_key_code():
    out = run("python3", "labs/s10/scan_code.py")
    # Before section 11 these are literals and calls in the code; after it, the key types sit in the registry of
    # crypto_policy.py and the TLS groups in config/crypto-policy.toml (rules/policy.yml). Same names either way.
    for expected in ("ML-KEM-768", "ML-DSA-65", "X25519MLKEM768", "RSA-2048", "RSA-3072", "EC SECP256R1", "RSA-OAEP", "RSA-PSS",
                     "ECDSA-SHA256", "SSH key ssh-ed25519"):
        assert expected in out, expected


@pytest.mark.skipif(not has_cyclonedx, reason="needs cyclonedx-python-lib (make test IMAGE=post-quantum-lab:2)")
def test_cbom_is_valid_cyclonedx_1_7():
    cbom = load("build_cbom")
    doc, _notes = cbom.build()
    assert doc["specVersion"] == "1.7"
    assert cbom.validate(json.dumps(doc)) is None
    certs = [c for c in doc["components"] if c.get("cryptoProperties", {}).get("assetType") == "certificate"]
    assert {c["name"] for c in certs} >= {"api.harborledger.example", "Harbor Ledger Test Root CA"}
    broken = dict(doc, specVersion="1.7", components=[{"type": "cryptographic-asset", "name": "x", "bom-ref": "x",
                                                        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"algorithmFamily": "NOT-A-FAMILY"}}}])
    assert cbom.validate(json.dumps(broken)) is not None


def test_read_sslyze_summary(tmp_path):
    report = {"server_scan_results": [{"server_location": {"hostname": "api.harborledger.example", "port": 8443, "ip_address": "10.0.0.2"},
              "scan_result": {
                  "tls_1_2_cipher_suites": {"result": {"accepted_cipher_suites": []}},
                  "tls_1_3_cipher_suites": {"result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_AES_256_GCM_SHA384"}}]}},
                  "supported_groups": {"result": {"supported_post_quantum_groups": [], "supported_elliptic_curve_groups": ["x25519"],
                                                  "supported_finite_field_dh_groups": []}},
                  "certificate_info": {"result": {"certificate_deployments": [{"received_certificate_chain": [{
                      "subject": {"rfc4514_string": "CN=api.harborledger.example"}, "issuer": {"rfc4514_string": "CN=Root"},
                      "public_key": {"algorithm": "ECPublicKey", "key_size": 256, "ec_curve_name": "secp256r1"},
                      "signature_algorithm_oid": {"name": "ecdsa-with-SHA256"}, "not_valid_after": "2027-03-03T00:00:00"}]}]}}}}]}
    path = tmp_path / "sslyze.json"
    path.write_text(json.dumps(report))
    ep = load("read_sslyze").endpoint(path)
    assert ep["role"] == "harbor-ledger" and ep["groups"] == ["x25519"] and ep["post_quantum_groups"] == []
    assert ep["cipher_suites"] == [{"name": "TLS_AES_256_GCM_SHA384", "id": "0x13,0x02"}]
