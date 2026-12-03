import base64
import json

import pytest

from harbor_ledger import tokens

USER = "ana.costa@harborledger.example"


def test_issue_and_verify():
    claims = tokens.verify(tokens.issue(USER, "accountant"))
    assert claims["sub"] == USER and claims["role"] == "accountant"


def test_header_says_es256_and_signature_is_64_bytes():
    token = tokens.issue(USER, "accountant")
    header, _, sig = token.split(".")
    assert json.loads(base64.urlsafe_b64decode(header + "==")) == {"alg": "ES256", "typ": "JWT"}
    assert len(base64.urlsafe_b64decode(sig + "==")) == 64


def test_tampered_claims_are_rejected():
    header, claims, sig = tokens.issue(USER, "accountant").split(".")
    forged = base64.urlsafe_b64encode(json.dumps(
        {"iss": tokens.ISSUER, "sub": USER, "role": "admin", "exp": 4102444800}).encode()).rstrip(b"=").decode()
    with pytest.raises(tokens.TokenError, match="bad signature"):
        tokens.verify(f"{header}.{forged}.{sig}")


def test_alg_none_is_rejected():
    _, claims, _ = tokens.issue(USER, "accountant").split(".")
    none_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    with pytest.raises(tokens.TokenError, match="unexpected algorithm"):
        tokens.verify(f"{none_header}.{claims}.")


def test_expired_token_is_rejected():
    token = tokens.issue(USER, "accountant", now=1_000_000)
    with pytest.raises(tokens.TokenError, match="expired"):
        tokens.verify(token, now=1_000_000 + tokens.LIFETIME_SECONDS)
