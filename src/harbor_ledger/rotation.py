"""Key and certificate rotation without downtime (section 11.4).

Session token key (`harbor keys rotate tokens`, then `harbor keys retire tokens`):
- The current key becomes the previous one (keys/jwt-<alg>.previous.key) and a new key takes its place. New tokens
  carry the new "kid"; tokens signed before the rotation carry the old "kid" and still verify, because
  tokens.verification_keys() accepts both. That is the JWK Set pattern: publish the new key, keep the old one.
- The previous key is retired only after the longest token it signed has expired (tokens.lifetime_seconds).

API certificate (`harbor keys rotate api-cert`, then `kill -HUP` the server):
- A new server key and certificate from the same test root. The files are replaced atomically; a running
  `harbor serve` loads them on SIGHUP for new connections, while open connections finish on the old one.

The SSH host key rotation is in labs/s11/rotation/ssh_rotation.sh (OpenSSH does it: UpdateHostKeys).
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import pki, tokens


class RotationError(Exception):
    pass


def _replace(path: Path, data: bytes, mode: int | None = None) -> None:
    """Write a file atomically: a reader sees the old file or the new one, never half of each."""
    tmp = path.with_name(path.name + ".new")
    tmp.write_bytes(data)
    if mode is not None:
        tmp.chmod(mode)
    os.replace(tmp, path)


# ------------------------------------------------------------------ session token key

def rotate_token_key(p: pki.Paths | None = None) -> tuple[str, str]:
    """Make a new token signing key; keep the old one as "previous" for verification. Returns (old kid, new kid)."""
    p = p or pki.paths()
    alg = tokens.JWT_ALG
    key, pub = p.token_key(alg), p.token_pub(alg)
    prev_key, prev_pub = p.token_key(alg, previous=True), p.token_pub(alg, previous=True)
    if prev_key.exists():
        raise RotationError(f"{prev_key.name} is still in its overlap window: retire it first")
    old_kid = tokens.kid_of(pki.load_public_key(pub))
    os.replace(pub, prev_pub)
    os.replace(key, prev_key)
    os.utime(prev_key)  # the rotation time, which retire_token_key() checks
    new = pki.new_jwt_mldsa_key()
    pki._write_key(key, new)
    pki._write_pub(pub, new)
    return old_kid, tokens.kid_of(new)


def retire_token_key(p: pki.Paths | None = None, *, force: bool = False, now: float | None = None) -> str:
    """Delete the previous token key once every token it signed has expired. Returns its kid."""
    p = p or pki.paths()
    alg = tokens.JWT_ALG
    prev_key, prev_pub = p.token_key(alg, previous=True), p.token_pub(alg, previous=True)
    if not prev_key.exists():
        raise RotationError("no previous token key to retire")
    age = (time.time() if now is None else now) - prev_key.stat().st_mtime
    if age < tokens.LIFETIME_SECONDS and not force:
        raise RotationError(f"rotated {int(age // 60)} min ago; tokens it signed stay valid for up to "
                            f"{tokens.LIFETIME_SECONDS // 60} min. Retire it after that (or --force)")
    kid = tokens.kid_of(pki.load_public_key(prev_pub))
    prev_key.unlink()
    prev_pub.unlink()
    return kid


# ------------------------------------------------------------------ API certificate

def rotate_api_cert(p: pki.Paths | None = None, days: int = 90) -> tuple[str, str]:
    """A new API server key and certificate from the test root. Returns (old serial, new serial) in hex."""
    p = p or pki.paths()
    if not p.api_ca_key.exists():
        raise RotationError(f"no {p.api_ca_key.name}: this state/ was made before section 11; run harbor setup --force")
    old = x509.load_pem_x509_certificate(p.api_server_cert.read_bytes())
    ca_cert = x509.load_pem_x509_certificate(p.api_ca_cert.read_bytes())
    ca_key = pki.load_private_key(p.api_ca_key)
    key = pki.new_api_key()
    cert = pki._leaf(pki.API_HOST, key, ca_cert, ca_key, dns=[pki.API_HOST, "localhost"], server=True, days=days)
    # Each file is replaced atomically. The server reads them only when told to (SIGHUP), and if it ever reads a
    # key and a certificate that do not match, the reload fails and it keeps serving with the old pair.
    staged_key = p.api_server_key.with_name(p.api_server_key.name + ".next")
    pki._write_key(staged_key, key)
    _replace(p.api_server_cert, cert.public_bytes(serialization.Encoding.PEM))
    os.replace(staged_key, p.api_server_key)
    return f"{old.serial_number:x}"[:16], f"{cert.serial_number:x}"[:16]
