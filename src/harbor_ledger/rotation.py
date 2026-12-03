"""Key and certificate rotation without downtime (section 11.4).

Session token key (`harbor keys rotate tokens`, then `harbor keys retire tokens`):
- The current key becomes the previous one (keys/jwt-<alg>.previous.key) and a new key takes its place. New tokens
  carry the new "kid"; tokens signed before the rotation carry the old "kid" and still verify, because
  tokens.verification_keys() accepts both. That is the JWK Set pattern: publish the new key, keep the old one.
- The previous key is retired only after the longest token it signed has expired (tokens.lifetime_seconds).

API certificate (`harbor keys rotate api-cert`, then `kill -HUP` the server):
- A new server key and certificate from the same test root. The files are replaced atomically; a running
  `harbor serve` loads them on SIGHUP for new connections, while open connections finish on the old one.

Internal mTLS chain (section 13), the same three steps for a whole CA:
- `harbor keys publish internal-ca`: a new CA with the key type in the policy (pki.internal_key), added to the
  internal trust bundle next to the old CA. Both sides trust both CAs (the payments server after SIGHUP).
- `harbor keys rotate payments-cert`, `harbor keys rotate api-client-cert`: a certificate from the new CA, one
  service at a time. The old files stay as *.previous.crt/key: switching back is copying them back.
- `harbor keys retire internal-ca`: the old CA leaves the bundle, and the *.previous files are deleted. Refused
  while a certificate from the old CA is still in use. After this, switching back means publishing the old CA again.

The SSH host key rotation is in labs/s11/rotation/ssh_rotation.sh (OpenSSH does it: UpdateHostKeys).
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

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


# ------------------------------------------------------------------ internal mTLS chain (section 13)

# The internal certificates the internal CA issues: name -> (certificate attribute, key attribute, DNS names, server?)
INTERNAL_CERTS = {
    "payments-cert": ("payments_cert", "payments_key", [pki.PAYMENTS_HOST, "localhost"], True),
    "api-client-cert": ("api_client_cert", "api_client_key", [pki.API_CLIENT_NAME], False),
}


def _cn(cert: x509.Certificate) -> str:
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _pem(certs: list[x509.Certificate]) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def _bundle(p: pki.Paths) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(p.internal_ca_cert.read_bytes())


def _issued_by(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except (ValueError, TypeError, InvalidSignature):  # another issuer name, another key type, a bad signature
        return False


def _issuer(p: pki.Paths) -> tuple[x509.Certificate, object]:
    """The CA that issues internal certificates now: the one in the bundle whose key is pki/internal-ca.key."""
    if not p.internal_ca_key.exists():
        raise RotationError("no internal-ca.key (a state/ made before section 13): run harbor keys publish internal-ca")
    key = pki.load_private_key(p.internal_ca_key)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for ca in _bundle(p):
        if ca.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == spki:
            return ca, key
    raise RotationError("internal-ca.key belongs to no CA in internal-ca.crt")


def describe_ca(ca: x509.Certificate) -> str:
    return f"{_cn(ca)}, {pki.key_type(ca.public_key())}"


def publish_internal_ca(p: pki.Paths | None = None) -> list[str]:
    """Step 1: a new internal CA (key type from the policy), trusted next to the old one. Returns the bundle."""
    p = p or pki.paths()
    bundle = _bundle(p)
    if len(bundle) > 1:
        raise RotationError("the internal trust bundle already has two CAs: finish that rotation first (retire)")
    key_type = pki.POLICY["pki"]["internal_key"]
    name = pki.internal_ca_name(key_type)
    names = {_cn(c) for c in bundle}
    n = 2
    while name in names:  # the same key type again (a new key): keep the names apart
        name, n = f"{pki.internal_ca_name(key_type)} {n}", n + 1
    key = pki.new_internal_key()
    ca = pki._ca(name, key, days=3650)
    staged = p.internal_ca_key.with_name(p.internal_ca_key.name + ".next")
    pki._write_key(staged, key)
    _replace(p.internal_ca_cert, _pem(bundle + [ca]))   # trust first ...
    os.replace(staged, p.internal_ca_key)              # ... then the new CA may issue
    return [describe_ca(c) for c in bundle + [ca]]


def rotate_internal_cert(which: str, p: pki.Paths | None = None, days: int = 90) -> tuple[str, str]:
    """Step 2, for one service: a new key and certificate from the CA that issues now. The old pair is kept as
    *.previous until the old CA is retired. Returns (old, new) as "key type, issued by CA"."""
    p = p or pki.paths()
    cert_attr, key_attr, dns, server = INTERNAL_CERTS[which]
    cert_path, key_path = getattr(p, cert_attr), getattr(p, key_attr)
    ca, ca_key = _issuer(p)
    old = x509.load_pem_x509_certificate(cert_path.read_bytes())
    old_issuer = next((c for c in _bundle(p) if _issued_by(old, c)), None)
    key = pki.new_internal_key()
    cert = pki._leaf(_cn(old), key, ca, ca_key, dns=dns, server=server, days=days)
    shutil.copy2(cert_path, cert_path.with_name(cert_path.stem + ".previous.crt"))
    shutil.copy2(key_path, key_path.with_name(key_path.stem + ".previous.key"))
    staged = key_path.with_name(key_path.name + ".next")
    pki._write_key(staged, key)
    _replace(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    os.replace(staged, key_path)
    was = f"{pki.key_type(old.public_key())}, issued by {_cn(old_issuer) if old_issuer else 'an unknown CA'}"
    return was, f"{pki.key_type(cert.public_key())}, issued by {_cn(ca)}"


def retire_internal_ca(p: pki.Paths | None = None) -> list[str]:
    """Step 3: remove every other CA from the trust bundle, once no internal certificate comes from one.
    Returns the CAs removed."""
    p = p or pki.paths()
    ca, _key = _issuer(p)
    old = [c for c in _bundle(p) if c != ca]
    if not old:
        raise RotationError("the internal trust bundle has one CA only: nothing to retire")
    for which, (cert_attr, _k, _d, _s) in INTERNAL_CERTS.items():
        path = getattr(p, cert_attr)
        if not _issued_by(x509.load_pem_x509_certificate(path.read_bytes()), ca):
            raise RotationError(f"{path.name} still comes from the old CA: harbor keys rotate {which} first")
    _replace(p.internal_ca_cert, _pem([ca]))
    for cert_attr, key_attr, _d, _s in INTERNAL_CERTS.values():
        for path in (getattr(p, cert_attr), getattr(p, key_attr)):
            path.with_name(path.stem + ".previous" + path.suffix).unlink(missing_ok=True)
    return [describe_ca(c) for c in old]
