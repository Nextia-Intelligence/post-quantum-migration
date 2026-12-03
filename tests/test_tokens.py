import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from harbor_ledger import pki, tokens

USER = "ana.costa@harborledger.example"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def header_of(token: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))


def es256_token(kid: str | None = None) -> str:
    """A token signed the way Harbor Ledger did before section 7: ES256 (ECDSA P-256, SHA-256, raw r||s)."""
    key = ec.generate_private_key(ec.SECP256R1())
    header = {"alg": "ES256", "typ": "JWT", **({"kid": kid} if kid else {})}
    claims = {"iss": tokens.ISSUER, "sub": USER, "role": "accountant", "iat": 1, "exp": 4102444800}
    signing_input = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return signing_input + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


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


def test_es256_tokens_are_rejected_since_the_transition_ended():
    """Section 13: ES256 left tokens.accept. A token from before section 7 (no kid) or with a kid: both refused
    before any key is looked up."""
    assert tokens.ACCEPTED_ALGS == ("ML-DSA-65",)
    for token in (es256_token(), es256_token(kid="es256-0123456789abcdef")):
        with pytest.raises(tokens.TokenError, match="unexpected algorithm 'ES256'"):
            tokens.verify(token)


def test_no_es256_key_is_left():
    assert not (pki.paths().keys / "jwt-es256.key").exists()


def test_unknown_kid_is_rejected():
    stranger = mldsa.MLDSA65PrivateKey.generate()
    with pytest.raises(tokens.TokenError, match="unknown key id"):
        tokens.verify(tokens.issue(USER, "admin", private_key=stranger))


def test_header_alg_must_match_the_key(monkeypatch):
    """Algorithm confusion: during a move to ML-DSA-87, an ML-DSA-87 header pointing at the ML-DSA-65 key's kid is
    refused before any signature check."""
    monkeypatch.setattr(tokens, "ACCEPTED_ALGS", ("ML-DSA-87", "ML-DSA-65"))
    token = tokens.issue(USER, "accountant")
    _, claims_b64, sig = token.split(".")
    kid = header_of(token)["kid"]
    forged = b64(json.dumps({"alg": "ML-DSA-87", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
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
