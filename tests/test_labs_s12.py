"""The section 12 labs run and print what the lectures show, and the rollout flag rolls back."""

import importlib.util
import os
import socket
import ssl
import subprocess
from pathlib import Path

import pytest

from conftest import needs_pqc_openssl
from harbor_ledger import crypto_policy, pki, services, tls

REPO = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy())
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


# ---- 12.1 the backlog -------------------------------------------------------------------------

def test_lab_12_1_backlog_order():
    out = run("python3", "labs/s12/backlog/backlog.py")
    backlog, watch = out.split("Watch list")
    order = [line.split()[1] for line in backlog.splitlines() if line[2:4].strip().isdigit()]
    # At s12 the backlog was backup-v1-restore, es256-transition, internal-mtls-rsa, ssh-ed25519-keys (in that
    # order). Section 13 did all four, so they are under "Done" and only the watch list is left.
    assert order == [] and "(empty: everything we can do ourselves is done)" in backlog
    assert all(i in backlog.split("== Left")[0] for i in ("v1 backup", "ES256", "ML-DSA-65 internal CA", "ssh-mldsa44-ed25519"))
    assert all(i in watch for i in ("x25519-fallback", "release-rsa-signature", "api-cert-ecdsa"))


def test_a_legacy_entry_without_a_place_in_the_backlog_fails(tmp_path, capsys):
    backlog = load("backlog", "labs/s12/backlog/backlog.py")
    rules = tmp_path / "rules.toml"
    rules.write_text((REPO / "config/crypto-rules.toml").read_text() + '''
[[legacy]]
id = "partner-sftp-rsa"
why = "A partner's SFTP server only has an RSA host key."
owner = "platform team"
settings = []
uses = ["RSA"]
files = []
expires = 2027-06-30
''')
    assert backlog.main(rules) == 1
    assert "partner-sftp-rsa has no factors" in capsys.readouterr().out


# ---- 12.2 the dependency check ----------------------------------------------------------------

def test_version_numbers():
    deps = load("deps_check", "scripts/deps_check.py")
    assert deps.numbers("10.6p2") == (10, 6, 2) and deps.numbers("3.0.22") < deps.numbers("3.5.0")
    result = deps.check({"name": "python-ssl", "min": "99.0.0", "needs": [], "why": "test"})
    assert result["problems"] == ["too old: 99.0.0 or newer needed"]


@needs_pqc_openssl
def test_deps_check_passes_in_the_lab_image(tmp_path):
    out = run("python3", "scripts/deps_check.py", "--record", str(tmp_path / "deps.json"))
    assert "== PASS: 4 dependencies" in out and "X25519MLKEM768" in out


# ---- 12.3 the rollout flag --------------------------------------------------------------------

def x25519_only_call(port: int) -> bool:
    ctx = ssl.create_default_context(cafile=str(pki.paths().api_ca_cert))
    tls.set_groups(ctx, "X25519")
    try:
        with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname=pki.API_HOST) as s:
            s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            return s.recv(64).startswith(b"HTTP/1.0 200")
    except (ssl.SSLError, OSError):
        return False


@needs_pqc_openssl
def test_canary_then_rollback_without_restart(tmp_path, monkeypatch):
    policy = tmp_path / "policy.toml"
    text = (REPO / "config/crypto-policy.toml").read_text()
    policy.write_text(text.replace("percent = 0 ", "percent = 50 "))
    monkeypatch.setitem(crypto_policy.POLICY, "_file", str(policy))
    api, payments = services.start(api_port=0, payments_port=0, api_host="127.0.0.1")
    try:
        port = api.server_address[1]
        assert api.canary is not None
        assert [x25519_only_call(port) for _ in range(4)] == [True, False, True, False]  # every second one: canary
        policy.write_text(text)  # percent = 0: the rollback
        services.apply_rollout(api)
        assert api.canary is None
        assert all(x25519_only_call(port) for _ in range(4))
    finally:
        for server in (api, payments):
            server.shutdown()
            server.server_close()


def test_a_bad_flag_is_refused_and_a_weak_flag_fails_the_check(tmp_path):
    text = (REPO / "config/crypto-policy.toml").read_text()
    bad = tmp_path / "bad.toml"
    bad.write_text(text.replace("percent = 0 ", "percent = 150 "))
    with pytest.raises(crypto_policy.PolicyError, match="rollout.percent = 150"):
        crypto_policy.load(bad)
    check = load("crypto_check", "scripts/crypto_check.py")
    weak = tmp_path / "weak.toml"
    weak.write_text(text.replace('value = ["X25519MLKEM768"]', 'value = ["secp256r1"]'))
    import datetime as dt
    r = check.run(REPO, weak, REPO / "config/crypto-rules.toml", dt.date(2026, 12, 3))
    assert r.failures == 1 and any("rollout tls.groups = secp256r1" in line and "FAIL" in line for line in r.lines)


@needs_pqc_openssl
def test_lab_12_3_rollout():
    out = run("bash", "labs/s12/rollout/rollout.sh")
    steps = out.split("== ")
    assert "canary            12       4   33.3%" in steps[2] and "4 x NO_SUITABLE_KEY_SHARE" in steps[2]
    assert "stable            48       0    0.0%" in steps[3] and "rollout off" in steps[3]
    assert "SecP384r1MLKEM1024 first              16       0   SecP384r1MLKEM1024 16" in steps[4]
