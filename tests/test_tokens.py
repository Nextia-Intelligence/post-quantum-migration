import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from harbor_ledger import pki, tokens

USER = "ana.costa@harborledger.example"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def header_of(token: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))


def es256_key():
    return pki.load_private_key(pki.paths().jwt_key)


def test_issue_and_verify():
    claims = tokens.verify(tokens.issue(USER, "accountant"))
    assert claims["sub"] == USER and claims["role"] == "accountant"


def test_new_tokens_are_ml_dsa_65_with_a_kid():
    token = tokens.issue(USER, "accountant")
    header = header_of(token)
    assert header["alg"] == "ML-DSA-65" and header["typ"] == "JWT"
    assert header["kid"].startswith("ml-dsa-65-")
    assert len(base64.urlsafe_b64decode(token.split(".")[2] + "==")) == 3309     # FIPS 204, ML-DSA-65


def test_ml_dsa_signature_uses_the_empty_context():
    """RFC 9964: the context string MUST be empty, so any JOSE library can verify our tokens."""
    token = tokens.issue(USER, "accountant")
    signing_input, _, sig = token.rpartition(".")
    public = pki.load_public_key(pki.paths().jwt_mldsa_pub)
    public.verify(base64.urlsafe_b64decode(sig + "=="), signing_input.encode())


def test_es256_tokens_still_verify_during_the_transition():
    token = tokens.issue(USER, "accountant", private_key=es256_key())
    assert header_of(token)["alg"] == "ES256"
    assert tokens.verify(token)["sub"] == USER


def test_es256_token_from_before_the_switch_has_no_kid_and_still_verifies():
    old = tokens.issue(USER, "accountant", private_key=es256_key())
    header_b64, claims_b64, sig = old.split(".")
    no_kid = b64(b'{"alg":"ES256","typ":"JWT"}')
    # Re-sign with the old header layout, exactly as section 6 code did.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r, s = decode_dss_signature(es256_key().sign(f"{no_kid}.{claims_b64}".encode(), ec.ECDSA(hashes.SHA256())))
    legacy = f"{no_kid}.{claims_b64}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
    assert tokens.verify(legacy)["sub"] == USER


def test_es256_rejected_after_the_transition(monkeypatch):
    token = tokens.issue(USER, "accountant", private_key=es256_key())
    monkeypatch.setattr(tokens, "ACCEPTED_ALGS", ("ML-DSA-65",))
    with pytest.raises(tokens.TokenError, match="unexpected algorithm"):
        tokens.verify(token)


def test_unknown_kid_is_rejected():
    stranger = mldsa.MLDSA65PrivateKey.generate()
    with pytest.raises(tokens.TokenError, match="unknown key id"):
        tokens.verify(tokens.issue(USER, "admin", private_key=stranger))


def test_header_alg_must_match_the_key():
    """Algorithm confusion: an ES256 header pointing at the ML-DSA key's kid is refused before any check."""
    token = tokens.issue(USER, "accountant")
    _, claims_b64, sig = token.split(".")
    kid = header_of(token)["kid"]
    forged = b64(json.dumps({"alg": "ES256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
    with pytest.raises(tokens.TokenError, match="does not match key"):
        tokens.verify(f"{forged}.{claims_b64}.{sig}")


def test_tampered_claims_are_rejected():
    header, claims, sig = tokens.issue(USER, "accountant").split(".")
    forged = b64(json.dumps({"iss": tokens.ISSUER, "sub": USER, "role": "admin", "exp": 4102444800}).encode())
    with pytest.raises(tokens.TokenError, match="bad signature"):
        tokens.verify(f"{header}.{forged}.{sig}")


def test_alg_none_is_rejected():
    _, claims, _ = tokens.issue(USER, "accountant").split(".")
    none_header = b64(b'{"alg":"none","typ":"JWT"}')
    with pytest.raises(tokens.TokenError, match="unexpected algorithm"):
        tokens.verify(f"{none_header}.{claims}.")


def test_expired_token_is_rejected():
    token = tokens.issue(USER, "accountant", now=1_000_000)
    with pytest.raises(tokens.TokenError, match="expired"):
        tokens.verify(token, now=1_000_000 + tokens.LIFETIME_SECONDS)
