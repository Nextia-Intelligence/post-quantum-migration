"""Session tokens: JSON Web Tokens (JWT, RFC 7519) signed with ES256.

Cryptography in this file:
- ES256 = ECDSA with the P-256 curve and SHA-256 (RFC 7518, section 3.4).
- The signature is the raw 64-byte r||s value, base64url-encoded, as JWS requires.

Written by hand (no JWT library) so every step is visible.
"""

from __future__ import annotations

import base64
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from . import pki

# CRYPTO: JWT signature algorithm
JWT_ALG = "ES256"
ISSUER = "https://api.harborledger.example"
LIFETIME_SECONDS = 60 * 60


class TokenError(Exception):
    pass


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(user: str, role: str, private_key=None, now: int | None = None) -> str:
    """Return a signed JWT for this user."""
    private_key = private_key or pki.load_private_key(pki.paths().jwt_key)
    now = int(time.time()) if now is None else now
    header = {"alg": JWT_ALG, "typ": "JWT"}
    claims = {"iss": ISSUER, "sub": user, "role": role, "iat": now, "exp": now + LIFETIME_SECONDS}
    signing_input = _b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        _b64url(json.dumps(claims, separators=(",", ":")).encode())

    # CRYPTO: ECDSA P-256 over SHA-256
    der = private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return signing_input + "." + _b64url(signature)


def verify(token: str, public_key=None, now: int | None = None) -> dict:
    """Check the signature, the algorithm and the expiry. Return the claims."""
    public_key = public_key or pki.load_public_key(pki.paths().jwt_pub)
    try:
        header_b64, claims_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(claims_b64))
        signature = _b64url_decode(sig_b64)
    except ValueError as exc:
        raise TokenError("malformed token") from exc

    # Never let the token choose the algorithm ("alg": "none" and algorithm-confusion attacks).
    if header.get("alg") != JWT_ALG:
        raise TokenError(f"unexpected algorithm {header.get('alg')!r}")
    if len(signature) != 64:
        raise TokenError("bad signature length")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        public_key.verify(der, f"{header_b64}.{claims_b64}".encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise TokenError("bad signature") from exc

    now = int(time.time()) if now is None else now
    if claims.get("iss") != ISSUER:
        raise TokenError("wrong issuer")
    if claims.get("exp", 0) <= now:
        raise TokenError("token expired")
    return claims
