"""Checks for exercise 3. Run: make check-s03"""

import importlib.util
import tomllib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("crypto_lab", REPO / "labs/s03/crypto-basics/crypto_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

INVOICE = b'{"amount": "4820.00", "id": "INV-2041"}'
KEY = bytes(range(32))


# ---- Part A: the handshake --------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s03_answers.toml").read_text())


def norm(value):
    return value.strip().lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("key_exchange_group", "x25519"),
    ("client_key_share_bytes", 32),
    ("cipher_suite", "TLS_AES_256_GCM_SHA384"),
    ("certificate_verify_algorithm", "ecdsa_secp256r1_sha256"),
    ("round_trips_before_request", 1),
])
def test_handshake_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the lab output"


def test_encrypted_server_messages():
    given = [norm(m) for m in answers()["encrypted_server_messages"]]
    expected = [norm(m) for m in ["Encrypted Extensions", "Certificate", "Certificate Verify", "Finished"]]
    assert given == expected, "every server message after Server Hello, in order"


# ---- Part B: the primitives -------------------------------------------------------------------

def test_fingerprint():
    assert lab.fingerprint(b"INV-2041") == "f49b84069c61cc33eefc0cc06841d4e339da7e2416823e6da0f8a9ac45aec4f8"


def test_encrypt_then_decrypt():
    blob = lab.encrypt_invoice(KEY, "INV-2041", INVOICE)
    assert lab.decrypt_invoice(KEY, "INV-2041", blob) == INVOICE


def test_layout_is_nonce_ciphertext_tag():
    blob = lab.encrypt_invoice(KEY, "INV-2041", INVOICE)
    assert len(blob) == 12 + len(INVOICE) + 16
    nonce, rest = blob[:12], blob[12:]
    assert AESGCM(KEY).decrypt(nonce, rest, b"INV-2041") == INVOICE, "use the invoice id as associated data"


def test_new_nonce_every_time():
    blobs = {lab.encrypt_invoice(KEY, "INV-2041", INVOICE)[:12] for _ in range(20)}
    assert len(blobs) == 20, "never reuse a nonce with the same key"


def test_tampering_is_detected():
    blob = bytearray(lab.encrypt_invoice(KEY, "INV-2041", INVOICE))
    blob[15] ^= 1
    with pytest.raises(InvalidTag):
        lab.decrypt_invoice(KEY, "INV-2041", bytes(blob))


def test_ciphertext_cannot_move_to_another_invoice():
    blob = lab.encrypt_invoice(KEY, "INV-2041", INVOICE)
    with pytest.raises(InvalidTag):
        lab.decrypt_invoice(KEY, "INV-2042", blob)


def test_sign_and_verify():
    key = Ed25519PrivateKey.generate()
    sig = lab.sign_invoice(key, INVOICE)
    assert len(sig) == 64
    assert lab.verify_invoice(key.public_key(), INVOICE, sig) is True


def test_verify_returns_false_for_changed_data_or_wrong_key():
    key = Ed25519PrivateKey.generate()
    sig = lab.sign_invoice(key, INVOICE)
    assert lab.verify_invoice(key.public_key(), INVOICE.replace(b"4820", b"9820"), sig) is False
    assert lab.verify_invoice(Ed25519PrivateKey.generate().public_key(), INVOICE, sig) is False
