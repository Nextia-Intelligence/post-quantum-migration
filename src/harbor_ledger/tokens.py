"""Session tokens: JSON Web Tokens (JWT, RFC 7519) signed with ML-DSA-65.

Cryptography in this file:
- New tokens: ML-DSA-65 (FIPS 204). JOSE algorithm name "ML-DSA-65", registered by RFC 9964 (May 2026) in the IANA
  "JSON Web Signature and Encryption Algorithms" registry. RFC 9964: the context string MUST be empty, and the
  signature is the 3309-byte ML-DSA-65 signature, base64url-encoded.
- Transition window: tokens signed with ES256 (ECDSA P-256 and SHA-256, RFC 7518 section 3.4) before the switch are
  still accepted. Every token names its key with "kid"; the key decides the algorithm, never the token.
- The ES256 signature is the raw 64-byte r||s value, base64url-encoded, as JWS requires.
- Since section 11 the algorithms come from config/crypto-policy.toml (tokens.sign, tokens.accept), and a rotated
  key stays accepted until the tokens it signed have expired (keys/jwt-<alg>.previous.key, rotation.py).

Written by hand (no JWT library) so every step is visible.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from . import crypto_policy, pki

# CRYPTO: JWT signature algorithm for new tokens: policy tokens.sign
JWT_ALG = crypto_policy.POLICY["tokens"]["sign"]
# CRYPTO: algorithms still accepted when verifying: policy tokens.accept. Remove "ES256" there when the transition ends.
ACCEPTED_ALGS = tuple(crypto_policy.POLICY["tokens"]["accept"])
ISSUER = "https://api.harborledger.example"
LIFETIME_SECONDS = crypto_policy.POLICY["tokens"]["lifetime_seconds"]


class TokenError(Exception):
    pass


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def alg_of(key) -> str:
    """The JOSE algorithm name for a private or public key."""
    if isinstance(key, crypto_policy.ML_DSA_KEYS):
        return key.__class__.__name__[:7].replace("MLDSA", "ML-DSA-")  # MLDSA65PublicKey -> ML-DSA-65
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and key.curve.name == "secp256r1":
        return "ES256"
    raise TokenError(f"no JOSE algorithm for {type(key).__name__}")


def kid_of(key) -> str:
    """A short key id: the algorithm and the first 8 bytes of SHA-256 over the public key (SubjectPublicKeyInfo)."""
    public = key.public_key() if hasattr(key, "public_key") else key
    spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"{alg_of(key).lower()}-{hashlib.sha256(spki).hexdigest()[:16]}"


def verification_keys() -> dict:
    """kid -> public key, for every key whose tokens we accept: for each algorithm in tokens.accept, the current key
    and, after a rotation, the previous one (until it is retired). Like a JWK Set with several "kid"s."""
    p = pki.paths()
    keys = []
    for alg in ACCEPTED_ALGS:
        for path in (p.token_pub(alg), p.token_pub(alg, previous=True)):
            if path.exists():
                keys.append(pki.load_public_key(path))
    return _by_kid(keys)


def _by_kid(keys: list) -> dict:
    table = {kid_of(k): k for k in keys}
    for k in keys:
        if alg_of(k) == "ES256":
            table[None] = k  # tokens issued before section 7 have no "kid": only the ES256 key ever signed those
    return table


def _sign(private_key, signing_input: bytes) -> bytes:
    alg = alg_of(private_key)
    if alg.startswith("ML-DSA-"):
        # CRYPTO: ML-DSA (44, 65 or 87), empty context string (RFC 9964)
        return private_key.sign(signing_input)
    # CRYPTO: ECDSA P-256 over SHA-256 (legacy ES256)
    r, s = decode_dss_signature(private_key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _verify(public_key, alg: str, signature: bytes, signing_input: bytes) -> None:
    if alg.startswith("ML-DSA-"):
        public_key.verify(signature, signing_input)
        return
    if len(signature) != 64:
        raise TokenError("bad signature length")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    public_key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))


def issue(user: str, role: str, private_key=None, now: int | None = None) -> str:
    """Return a signed JWT for this user. Without a key: Harbor Ledger's current token key (policy tokens.sign)."""
    private_key = private_key or pki.load_private_key(pki.paths().token_key(JWT_ALG))
    now = int(time.time()) if now is None else now
    header = {"alg": alg_of(private_key), "kid": kid_of(private_key), "typ": "JWT"}
    claims = {"iss": ISSUER, "sub": user, "role": role, "iat": now, "exp": now + LIFETIME_SECONDS}
    signing_input = _b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        _b64url(json.dumps(claims, separators=(",", ":")).encode())
    return signing_input + "." + _b64url(_sign(private_key, signing_input.encode()))


def verify(token: str, public_key=None, now: int | None = None) -> dict:
    """Check the key id, the algorithm, the signature and the expiry. Return the claims.

    public_key: verify against this one key only (tests and labs). Without it: Harbor Ledger's accepted keys.
    """
    keys = _by_kid([public_key]) if public_key is not None else verification_keys()
    try:
        header_b64, claims_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(claims_b64))
        signature = _b64url_decode(sig_b64)
    except ValueError as exc:
        raise TokenError("malformed token") from exc

    # Never let the token choose the algorithm ("alg": "none" and algorithm-confusion attacks).
    # The kid picks one of our keys; that key fixes the algorithm; the header must agree with it.
    alg = header.get("alg")
    if alg not in ACCEPTED_ALGS:
        raise TokenError(f"unexpected algorithm {alg!r}")
    key = keys.get(header.get("kid"))
    if key is None:
        raise TokenError(f"unknown key id {header.get('kid')!r}")
    if alg_of(key) != alg:
        raise TokenError(f"algorithm {alg!r} does not match key {header.get('kid')!r}")
    try:
        _verify(key, alg, signature, f"{header_b64}.{claims_b64}".encode())
    except InvalidSignature as exc:
        raise TokenError("bad signature") from exc

    now = int(time.time()) if now is None else now
    if claims.get("iss") != ISSUER:
        raise TokenError("wrong issuer")
    if claims.get("exp", 0) <= now:
        raise TokenError("token expired")
    return claims
