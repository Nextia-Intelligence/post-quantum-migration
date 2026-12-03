import base64
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from harbor_ledger import backups, pki
from harbor_ledger.data import INVOICES

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("make_v1_backup", REPO / "labs/s06/backup-migration/make_v1_backup.py")
legacy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(legacy)


def env(path):
    return json.loads(Path(path).read_text())


def save(path, envelope):
    Path(path).write_text(json.dumps(envelope))


# ---- v2: AES-256-GCM, data key wrapped with ML-KEM-768 -----------------------------------------------------

def test_round_trip(tmp_path):
    path = backups.create(tmp_path / "b.json")
    assert backups.restore(path)["invoices"] == INVOICES


def test_file_does_not_contain_plaintext(tmp_path):
    path = backups.create(tmp_path / "b.json")
    assert "Marlow Fisheries" not in path.read_text()


def test_envelope_shape(tmp_path):
    e = env(backups.create(tmp_path / "b.json"))
    assert e["header"]["format"] == "harbor-backup-v2"
    assert e["header"]["cipher"] == "AES-256-GCM"
    assert e["header"]["key_wrap"] == "ML-KEM-768+HKDF-SHA256+AES-KW"
    assert len(base64.b64decode(e["kem_ciphertext"])) == 1088   # ML-KEM-768 ciphertext (FIPS 203, table 3)
    assert len(base64.b64decode(e["wrapped_key"])) == 40        # AES key wrap of a 32-byte key (RFC 3394)
    assert len(base64.b64decode(e["nonce"])) == 12


def test_backup_key_is_ml_kem_768_and_readable_by_both_libraries(lab_keys):
    key = pki.load_private_key(lab_keys.backup_kem_key)
    assert isinstance(key, MLKEM768PrivateKey)
    assert len(key.private_bytes_raw()) == 64                    # seed form: d and z


def test_creating_a_backup_needs_only_the_public_key(tmp_path, lab_keys):
    pub = pki.load_public_key(lab_keys.backup_kem_pub)
    path = backups.create(tmp_path / "b.json", public_key=pub)
    assert backups.restore(path)["invoices"] == INVOICES


def test_tampered_ciphertext_fails(tmp_path):
    path = backups.create(tmp_path / "b.json")
    e = env(path)
    ct = bytearray(base64.b64decode(e["ciphertext"]))
    ct[0] ^= 1
    e["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    save(path, e)
    with pytest.raises(InvalidTag):
        backups.restore(path)


def test_tampered_kem_ciphertext_fails_at_unwrap(tmp_path):
    # ML-KEM does not raise on a changed ciphertext (implicit rejection): it returns a different secret.
    # The AES key unwrap then fails its integrity check.
    path = backups.create(tmp_path / "b.json")
    e = env(path)
    kc = bytearray(base64.b64decode(e["kem_ciphertext"]))
    kc[100] ^= 1
    e["kem_ciphertext"] = base64.b64encode(bytes(kc)).decode()
    save(path, e)
    with pytest.raises(InvalidUnwrap):
        backups.restore(path)


def test_wrong_private_key_fails(tmp_path):
    path = backups.create(tmp_path / "b.json")
    with pytest.raises(InvalidUnwrap):
        backups.restore(path, MLKEM768PrivateKey.generate())


def test_header_is_bound_to_the_data(tmp_path):
    path = backups.create(tmp_path / "b.json")
    e = env(path)
    e["header"]["created"] += 1
    save(path, e)
    with pytest.raises(InvalidTag):
        backups.restore(path)


def test_each_backup_uses_a_new_key_and_nonce(tmp_path):
    a = env(backups.create(tmp_path / "a.json"))
    b = env(backups.create(tmp_path / "b.json"))
    assert a["nonce"] != b["nonce"] and a["wrapped_key"] != b["wrapped_key"] and a["kem_ciphertext"] != b["kem_ciphertext"]


def test_kek_is_derived_not_the_raw_shared_secret():
    secret = bytes(range(32))
    assert backups._kek(secret) != secret and len(backups._kek(secret)) == 32


# ---- v1: upgraded in section 13, and refused since ----------------------------------------------------------

def test_a_v1_backup_is_refused(tmp_path):
    old = legacy.create_v1(tmp_path / "old.json")
    assert env(old)["header"]["cipher"] == "AES-128-GCM"
    with pytest.raises(ValueError, match="formats read: harbor-backup-v2"):
        backups.restore(old)


def test_v1_header_cannot_be_downgraded_or_mixed(tmp_path):
    path = backups.create(tmp_path / "b.json")
    e = env(path)
    e["header"]["format"] = "harbor-backup-v1"                    # v2 body, v1 label: refused
    save(path, e)
    with pytest.raises(ValueError):
        backups.restore(path)


def test_unknown_format_is_refused(tmp_path):
    path = backups.create(tmp_path / "b.json")
    e = env(path)
    e["header"]["key_wrap"] = "none"
    save(path, e)
    with pytest.raises(ValueError):
        backups.restore(path)


def test_the_one_time_upgrade_job_keeps_the_records(tmp_path):
    """labs/s13/backups/upgrade_v1.py: the v1 reader that left Harbor Ledger, for the capstone's one-time upgrade."""
    spec = importlib.util.spec_from_file_location("upgrade_v1", REPO / "labs/s13/backups/upgrade_v1.py")
    job = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(job)
    old = legacy.create_v1(tmp_path / "ledger-1.v1.json")
    new = job.upgrade(old)
    assert env(new)["header"]["format"] == "harbor-backup-v2" and not old.exists()
    assert backups.restore(new)["invoices"] == INVOICES


def test_setup_adds_the_ml_kem_key_to_an_old_state_folder(tmp_path):
    p = pki.setup(tmp_path)
    p.backup_kem_key.unlink()
    p.backup_kem_pub.unlink()
    pki.setup(tmp_path)
    assert p.backup_kem_key.exists() and p.backup_kem_pub.exists()
    assert not (p.keys / "backup-wrap-rsa2048.key").exists()      # section 13: no RSA key for v1 backups any more
