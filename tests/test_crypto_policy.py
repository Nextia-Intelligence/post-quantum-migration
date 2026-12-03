"""Section 11: one place for cryptographic choices, and a check that fails on a weak or deprecated algorithm."""

import datetime as dt
import importlib.util
import os
import shutil
import subprocess
import tomllib
import sys
from pathlib import Path

import pytest

from harbor_ledger import crypto_policy, pki, tokens

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("crypto_check", REPO / "scripts/crypto_check.py")
crypto_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crypto_check)
TODAY = dt.date(2026, 12, 3)


def check(root: Path, today=TODAY) -> crypto_check.Report:
    return crypto_check.run(root, root / "config/crypto-policy.toml", root / "config/crypto-rules.toml", today)


@pytest.fixture
def repo_copy(tmp_path):
    """The parts of the repository the checker reads, in a temporary folder we can break."""
    for part in ("config", "src", "ssh", "scripts"):
        shutil.copytree(REPO / part, tmp_path / part, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text, old
    path.write_text(text.replace(old, new))


# ---- the policy file is the one place ----------------------------------------------------------------------

def test_the_code_uses_the_policy():
    p = crypto_policy.POLICY
    assert tokens.JWT_ALG == p["tokens"]["sign"]
    assert crypto_policy.tls_groups() == ":".join(p["tls"]["groups"])


def test_an_unknown_algorithm_is_refused_when_the_policy_is_loaded(tmp_path):
    bad = tmp_path / "policy.toml"
    bad.write_text((REPO / "config/crypto-policy.toml").read_text().replace('sign = "ML-DSA-65"', 'sign = "ML-DSA-66"', 1))
    with pytest.raises(crypto_policy.PolicyError, match="tokens.sign = 'ML-DSA-66'"):
        crypto_policy.load(bad)


def test_switching_tokens_to_ml_dsa_87_is_a_config_change(tmp_path):
    """A new process with tokens.sign = ML-DSA-87: new keys, new tokens, and the old ML-DSA-65 tokens still verify."""
    policy = tmp_path / "policy.toml"
    policy.write_text((REPO / "config/crypto-policy.toml").read_text()
                      .replace('sign = "ML-DSA-65"                    #', 'sign = "ML-DSA-87"                    #')
                      .replace('accept = ["ML-DSA-65"]', 'accept = ["ML-DSA-87", "ML-DSA-65"]'))
    old_token = tokens.issue("ana.costa@harborledger.example", "accountant")
    code = ("from harbor_ledger import pki, tokens; pki.setup(); import sys; t = tokens.issue('ana.costa@harborledger.example', 'accountant');"
            "print(tokens.JWT_ALG, len(t)); tokens.verify(t); tokens.verify(sys.argv[1]); print('both verify')")
    env = dict(os.environ, HARBOR_CRYPTO_POLICY=str(policy), PYTHONPATH=str(REPO / "src"))
    out = subprocess.run([sys.executable, "-c", code, old_token], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stderr
    assert out.stdout.startswith("ML-DSA-87 ") and "both verify" in out.stdout
    assert pki.paths().token_key("ML-DSA-87").exists()


# ---- the check ---------------------------------------------------------------------------------------------

def test_the_repository_passes_the_check():
    r = check(REPO)
    assert r.failures == 0, "\n".join(r.lines)


def test_a_weak_choice_in_the_policy_fails(repo_copy):
    edit(repo_copy / "config/crypto-policy.toml", 'sign = "ML-DSA-65"                    #', 'sign = "ES256"                    #')
    r = check(repo_copy)
    assert r.failures == 1
    assert any("FAIL" in line and "tokens.sign = ES256" in line for line in r.lines)


def test_x25519_alone_fails(repo_copy):
    edit(repo_copy / "config/crypto-policy.toml", 'groups = ["X25519MLKEM768", "X25519"]', 'groups = ["X25519"]')
    assert check(repo_copy).failures == 0  # X25519 is a documented fallback...
    edit(repo_copy / "config/crypto-rules.toml", 'settings = ["tls.groups=X25519"]', "settings = []")
    assert check(repo_copy).failures == 1  # ...and only that entry allows it


def test_sha1_in_code_fails_even_with_a_legacy_entry(repo_copy):
    edit(repo_copy / "src/harbor_ledger/releases.py", "RELEASE_HASH = hashes.SHA256", "RELEASE_HASH = hashes.SHA1")
    r = check(repo_copy)
    assert any("FAIL" in line and "releases.py" in line and "SHA-1" in line for line in r.lines)


def test_an_algorithm_in_a_new_place_needs_its_own_entry(repo_copy):
    """ECDSA is allowed for the API certificate (a policy setting), not as code in another file."""
    edit(repo_copy / "src/harbor_ledger/webhooks.py", 'HEADER = "Harbor-Signature"', 'HEADER = "Harbor-Signature"\nSIGNER = "ES256"')
    r = check(repo_copy)
    assert any("FAIL" in line and "webhooks.py" in line and "ECDSA" in line for line in r.lines)


def test_comments_and_docstrings_are_not_code(repo_copy):
    edit(repo_copy / "src/harbor_ledger/webhooks.py", "class WebhookError(Exception):\n    pass",
         'class WebhookError(Exception):\n    """Not RSA-2048, not ES256: HMAC."""  # not SHA-1 either')
    assert check(repo_copy).failures == 0


def test_an_expired_legacy_entry_fails():
    r = check(REPO, today=dt.date(2027, 7, 1))
    failed = [line for line in r.lines if "FAIL" in line]
    assert failed and all("release-rsa-signature expired on 2027-06-30" in line for line in failed)


def test_a_legacy_entry_cannot_outlive_nist_ir_8547(repo_copy):
    edit(repo_copy / "config/crypto-rules.toml", "expires = 2027-12-31\n\n[[legacy]]\nid = \"release-rsa-signature\"",
         "expires = 2031-06-30\n\n[[legacy]]\nid = \"release-rsa-signature\"")
    r = check(repo_copy)
    assert any("x25519-fallback" in line and "after 2030-12-31" in line for line in r.lines)


def test_the_four_backlog_entries_are_gone_and_the_watch_list_has_review_dates():
    """Section 13: only the watch list is left, and every entry says when we look at it again."""
    rules = tomllib.loads((REPO / "config/crypto-rules.toml").read_text())
    entries = {e["id"]: e for e in rules["legacy"]}
    assert set(entries) == {"x25519-fallback", "release-rsa-signature", "api-cert-ecdsa"}
    assert all(isinstance(e["review"], dt.date) and e["review"] <= e["expires"] and e.get("waits_for") for e in entries.values())
    out = subprocess.run([sys.executable, str(REPO / "scripts/crypto_check.py"), "--today", "2026-12-03"],
                         capture_output=True, text=True).stdout
    assert "Watch list: why each legacy entry stays" in out and "review 2027-03-31" in out
    assert "== PASS: 3 legacy entries in use; next expiry: release-rsa-signature on 2027-06-30" in out


def test_the_command_line_exit_code(repo_copy):
    ok = subprocess.run([sys.executable, str(REPO / "scripts/crypto_check.py"), "--root", str(repo_copy), "--today", "2026-12-03"],
                        capture_output=True, text=True)
    assert ok.returncode == 0 and "== PASS" in ok.stdout
    edit(repo_copy / "config/crypto-policy.toml", 'min_version = "TLSv1.3"', 'min_version = "TLSv1.2"')
    bad = subprocess.run([sys.executable, str(REPO / "scripts/crypto_check.py"), "--root", str(repo_copy), "--today", "2026-12-03"],
                         capture_output=True, text=True)
    assert bad.returncode == 1 and "tls.min_version = TLSv1.2" in bad.stdout
