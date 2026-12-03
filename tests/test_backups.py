import base64
import json

import pytest
from cryptography.exceptions import InvalidTag

from harbor_ledger import backups
from harbor_ledger.data import INVOICES


def test_round_trip(tmp_path):
    path = backups.create(tmp_path / "b.json")
    assert backups.restore(path)["invoices"] == INVOICES


def test_file_does_not_contain_plaintext(tmp_path):
    path = backups.create(tmp_path / "b.json")
    assert "Marlow Fisheries" not in path.read_text()


def test_envelope_shape(tmp_path):
    env = json.loads(backups.create(tmp_path / "b.json").read_text())
    assert env["header"]["cipher"] == "AES-128-GCM"
    assert len(base64.b64decode(env["wrapped_key"])) == 256  # RSA-2048 ciphertext
    assert len(base64.b64decode(env["nonce"])) == 12


def test_tampered_ciphertext_fails(tmp_path):
    path = backups.create(tmp_path / "b.json")
    env = json.loads(path.read_text())
    ct = bytearray(base64.b64decode(env["ciphertext"]))
    ct[0] ^= 1
    env["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    path.write_text(json.dumps(env))
    with pytest.raises(InvalidTag):
        backups.restore(path)


def test_header_is_bound_to_the_data(tmp_path):
    path = backups.create(tmp_path / "b.json")
    env = json.loads(path.read_text())
    env["header"]["created"] += 1
    path.write_text(json.dumps(env))
    with pytest.raises(InvalidTag):
        backups.restore(path)


def test_each_backup_uses_a_new_key_and_nonce(tmp_path):
    a = json.loads(backups.create(tmp_path / "a.json").read_text())
    b = json.loads(backups.create(tmp_path / "b.json").read_text())
    assert a["nonce"] != b["nonce"] and a["wrapped_key"] != b["wrapped_key"]
