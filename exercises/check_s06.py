"""Checks for exercise 6. Run: make check-s06"""

import importlib.util
import os
import tomllib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("seal", REPO / "labs/s06/exercise/seal.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

KEY = MLKEM768PrivateKey.generate()
DATA = b'{"amount": "4820.00", "id": "INV-2041"}'
CTX = b"INV-2041"


# ---- Part A: the labs -------------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s06_answers.toml").read_text())


def norm(value):
    return value.strip().lower().replace(" ", "") if isinstance(value, str) else value


@pytest.mark.parametrize("question, expected", [
    ("ciphertext_bytes", 1088),
    ("shared_secret_bytes", 32),
    ("pyca_private_key_bytes", 64),
    ("seed_only_provparam", "ml-kem.output_formats=seed-only"),
    ("changed_ciphertext_raises", False),
    ("hybrid_shared_secret_bytes", 64),
    ("hybrid_first_secret", "ML-KEM"),
])
def test_lab_answer(question, expected):
    assert norm(answers()[question]) == norm(expected), f"{question}: look again at the lab output"


# ---- Part B: seal and open_sealed -------------------------------------------------------------

def reference_seal(public_key, plaintext, context):
    secret, kem_ct = public_key.encapsulate()
    nonce = os.urandom(12)
    return kem_ct + nonce + AESGCM(lab.derive_key(secret, context)).encrypt(nonce, plaintext, context)


def test_round_trip():
    assert lab.open_sealed(KEY, lab.seal(KEY.public_key(), DATA, CTX), CTX) == DATA


def test_layout_is_kem_ciphertext_nonce_aead():
    blob = lab.seal(KEY.public_key(), DATA, CTX)
    assert len(blob) == 1088 + 12 + len(DATA) + 16
    secret = KEY.decapsulate(blob[:1088])
    nonce, body = blob[1088:1100], blob[1100:]
    assert AESGCM(lab.derive_key(secret, CTX)).decrypt(nonce, body, CTX) == DATA, \
        "use derive_key(shared_secret, context) as the AES key, and the context as associated data"


def test_opens_a_blob_sealed_by_the_reference():
    assert lab.open_sealed(KEY, reference_seal(KEY.public_key(), DATA, CTX), CTX) == DATA


def test_new_kem_ciphertext_and_nonce_every_time():
    blobs = [lab.seal(KEY.public_key(), DATA, CTX) for _ in range(5)]
    assert len({b[:1088] for b in blobs}) == 5 and len({b[1088:1100] for b in blobs}) == 5


@pytest.mark.parametrize("where", [100, 1090, 1105])
def test_any_changed_byte_is_rejected(where):
    blob = bytearray(lab.seal(KEY.public_key(), DATA, CTX))
    blob[where] ^= 1
    with pytest.raises(InvalidTag):
        lab.open_sealed(KEY, bytes(blob), CTX)


def test_wrong_context_is_rejected():
    with pytest.raises(InvalidTag):
        lab.open_sealed(KEY, lab.seal(KEY.public_key(), DATA, CTX), b"INV-2042")


def test_wrong_private_key_is_rejected():
    with pytest.raises(InvalidTag):
        lab.open_sealed(MLKEM768PrivateKey.generate(), lab.seal(KEY.public_key(), DATA, CTX), CTX)

