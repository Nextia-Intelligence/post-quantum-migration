"""The test PKI and every long-term key Harbor Ledger uses.

Cryptography in this file (the algorithms come from config/crypto-policy.toml since section 11; today):
- Public API certificate chain: ECDSA P-256 keys, signed with ECDSA-SHA256 (until public CAs and browsers use
  ML-DSA certificates: legacy entry api-cert-ecdsa).
- Internal (service-to-service) chain for mTLS: ML-DSA-65 keys and signatures (section 13; RSA-2048 before).
  The CA key is kept in pki/internal-ca.key, so the chain can be rotated (rotation.py).
- JWT signing key: ML-DSA-65 (section 7). The ES256 key of the transition was deleted in section 13.
- Release signing key: ML-DSA-65 (section 7). The old RSA-3072 key still signs a second, legacy signature for
  customers whose verifiers are not upgraded yet (legacy entry release-rsa-signature).
- Backup key-wrapping key: ML-KEM-768 (section 6). The RSA-2048 key for v1 backups was deleted in section 13.
- Webhook secret: 32 random bytes per partner.

`harbor setup` writes everything to state/ (never committed). Keys are not encrypted on disk:
this is a lab, not production.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import crypto_policy, state_dir
from .data import PARTNERS

API_HOST = "api.harborledger.example"
PAYMENTS_HOST = "payments.internal.harborledger.example"
API_CLIENT_NAME = "harbor-api"  # the identity the API presents to the payments service

# Every algorithm below comes from config/crypto-policy.toml (section 11), through crypto_policy.py.
POLICY = crypto_policy.POLICY


# CRYPTO: public API certificate keys (root CA and server): policy pki.api_key
def new_api_key():
    return crypto_policy.new_key(POLICY["pki"]["api_key"])


# CRYPTO: internal mTLS certificate keys (CA, payments server, API client): policy pki.internal_key
def new_internal_key():
    return crypto_policy.new_key(POLICY["pki"]["internal_key"])


# CRYPTO: JWT signing key: policy tokens.sign (ML-DSA-65; JOSE "alg": "ML-DSA-65", RFC 9964)
def new_jwt_mldsa_key():
    return crypto_policy.new_token_key(POLICY["tokens"]["sign"])


# CRYPTO: release signing key: policy releases.sign (ML-DSA-65)
def new_release_mldsa_key():
    return crypto_policy.new_key(POLICY["releases"]["sign"])


# CRYPTO: legacy release signing key (RSA-3072): the second signature for old verifiers
def new_release_key():
    return crypto_policy.new_key("RSA-3072")


# CRYPTO: backup key-wrapping key (ML-KEM-768, saved in the seed form that OpenSSL and pyca both read)
def new_backup_kem_key():
    return crypto_policy.new_key("ML-KEM-768")


# CRYPTO: hash used in every certificate signature: policy pki.cert_hash
CERT_HASH = crypto_policy.CERT_HASHES[POLICY["pki"]["cert_hash"]]
# CRYPTO: webhook secret length: policy webhooks.secret_bytes
WEBHOOK_SECRET_BYTES = POLICY["webhooks"]["secret_bytes"]


@dataclass(frozen=True)
class Paths:
    root: Path

    @property
    def pki(self) -> Path:
        return self.root / "pki"

    @property
    def keys(self) -> Path:
        return self.root / "keys"

    def __getattr__(self, name: str) -> Path:  # e.g. paths.api_ca_cert -> state/pki/api-ca.crt
        files = {
            "api_ca_cert": "pki/api-ca.crt",
            "api_ca_key": "pki/api-ca.key",
            "api_server_cert": "pki/api-server.crt",
            "api_server_key": "pki/api-server.key",
            "internal_ca_cert": "pki/internal-ca.crt",   # the internal trust bundle: one CA, two during a rotation
            "internal_ca_key": "pki/internal-ca.key",    # the key of the CA that issues internal certificates now
            "payments_cert": "pki/payments-server.crt",
            "payments_key": "pki/payments-server.key",
            "api_client_cert": "pki/api-client.crt",
            "api_client_key": "pki/api-client.key",
            "release_key": "keys/release-rsa3072.key",
            "release_pub": "keys/release-rsa3072.pub",
            "jwt_mldsa_key": f"keys/jwt-{crypto_policy.file_tag(POLICY['tokens']['sign'])}.key",
            "jwt_mldsa_pub": f"keys/jwt-{crypto_policy.file_tag(POLICY['tokens']['sign'])}.pub",
            "release_mldsa_key": f"keys/release-{crypto_policy.file_tag(POLICY['releases']['sign'])}.key",
            "release_mldsa_pub": f"keys/release-{crypto_policy.file_tag(POLICY['releases']['sign'])}.pub",
            "backup_kem_key": "keys/backup-wrap-mlkem768.key",
            "backup_kem_pub": "keys/backup-wrap-mlkem768.pub",
        }
        if name in files:
            return self.root / files[name]
        raise AttributeError(name)

    def token_key(self, alg: str, previous: bool = False) -> Path:
        """The private key file for tokens signed with alg, e.g. keys/jwt-mldsa65.key. previous=True: the key that
        signed tokens before the last rotation (section 11.4), kept until those tokens have expired."""
        return self.keys / f"jwt-{crypto_policy.file_tag(alg)}{'.previous' if previous else ''}.key"

    def token_pub(self, alg: str, previous: bool = False) -> Path:
        return self.token_key(alg, previous).with_suffix(".pub")

    def release_key_for(self, alg: str) -> Path:
        return self.keys / f"release-{crypto_policy.file_tag(alg)}.key"

    def webhook_secret(self, partner: str) -> Path:
        return self.keys / f"webhook-{partner}.secret"


def paths(root: Path | None = None) -> Paths:
    return Paths(Path(root) if root else state_dir())


def key_type(public_key) -> str:
    """How logs and labs name a key: "ML-DSA-65", "ECDSA P-256", or the family and size of anything older."""
    if isinstance(public_key, crypto_policy.ML_DSA_KEYS):
        return "ML-DSA-" + type(public_key).__name__[5:7]          # MLDSA65PublicKey -> ML-DSA-65
    curve = getattr(getattr(public_key, "curve", None), "name", None)
    if curve:
        return {"secp256r1": "ECDSA P-256", "secp384r1": "ECDSA P-384"}.get(curve, curve)
    family = type(public_key).__name__.replace("PublicKey", "").replace("PrivateKey", "").lstrip("_")
    return f"{family}-{public_key.key_size}" if hasattr(public_key, "key_size") else family


def internal_ca_name(key_type: str | None = None) -> str:
    """The internal CA's name says its key type, so two CAs in the trust bundle during a rotation are told apart."""
    return f"Harbor Ledger Internal CA ({key_type or POLICY['pki']['internal_key']})"


def _name(common_name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Harbor Ledger (test)"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def _write_key(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    path.chmod(0o600)


def _write_pub(path: Path, key) -> None:
    path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _sig_hash(signing_key):
    """The hash for a certificate signature. ML-DSA signs the whole message itself: pyca wants None (RFC 9881)."""
    return None if isinstance(signing_key, crypto_policy.ML_DSA_KEYS) else CERT_HASH()


def _ca(common_name: str, key, days: int) -> x509.Certificate:
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(_name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, _sig_hash(key))
    )


def _leaf(common_name: str, key, ca_cert, ca_key, *, dns: list[str], server: bool, days: int = 90):
    now = dt.datetime.now(dt.timezone.utc)
    san: list[x509.GeneralName] = [x509.DNSName(d) for d in dns]
    if server:
        san.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    return (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, _sig_hash(ca_key))
    )


def setup(root: Path | None = None, *, force: bool = False) -> Paths:
    """Create the test PKI and all keys. Keeps existing ones, unless force=True; adds keys that are missing (for
    example the ML-KEM backup key in a state/ folder made before section 6)."""
    p = paths(root)
    _pq_signing_keys(p, force=force)
    if p.api_server_cert.exists() and not force:
        _application_keys(p, only_missing=True)
        return p
    p.pki.mkdir(parents=True, exist_ok=True)
    p.keys.mkdir(parents=True, exist_ok=True)

    # Public API: Harbor Ledger Test Root CA -> api.harborledger.example
    api_ca_key = new_api_key()
    api_ca = _ca("Harbor Ledger Test Root CA", api_ca_key, days=3650)
    api_key = new_api_key()
    api_cert = _leaf(API_HOST, api_key, api_ca, api_ca_key, dns=[API_HOST, "localhost"], server=True)
    _write_cert(p.api_ca_cert, api_ca)
    _write_key(p.api_ca_key, api_ca_key)  # section 11: kept so `harbor keys rotate api-cert` can issue a new cert
    _write_cert(p.api_server_cert, api_cert)
    _write_key(p.api_server_key, api_key)

    # Internal: Harbor Ledger Internal CA -> payments server and the API's client certificate
    int_ca_key = new_internal_key()
    int_ca = _ca(internal_ca_name(), int_ca_key, days=3650)
    pay_key = new_internal_key()
    pay_cert = _leaf(PAYMENTS_HOST, pay_key, int_ca, int_ca_key, dns=[PAYMENTS_HOST, "localhost"], server=True)
    cli_key = new_internal_key()
    cli_cert = _leaf(API_CLIENT_NAME, cli_key, int_ca, int_ca_key, dns=[API_CLIENT_NAME], server=False)
    _write_cert(p.internal_ca_cert, int_ca)
    _write_key(p.internal_ca_key, int_ca_key)  # section 13: kept so the internal chain can be rotated
    _write_cert(p.payments_cert, pay_cert)
    _write_key(p.payments_key, pay_key)
    _write_cert(p.api_client_cert, cli_cert)
    _write_key(p.api_client_key, cli_key)

    _application_keys(p)

    for partner in PARTNERS:
        secret_path = p.webhook_secret(partner)
        secret_path.write_text(secrets.token_hex(WEBHOOK_SECRET_BYTES) + "\n")
        secret_path.chmod(0o600)
    return p


def _application_keys(p: Paths, only_missing: bool = False) -> None:
    for key_path, pub_path, make in (
        (p.release_key, p.release_pub, new_release_key),
        (p.backup_kem_key, p.backup_kem_pub, new_backup_kem_key),
    ):
        if only_missing and key_path.exists():
            continue
        key = make()
        _write_key(key_path, key)
        _write_pub(pub_path, key)


def _pq_signing_keys(p: Paths, force: bool = False) -> None:
    """Section 7: the ML-DSA keys for tokens and releases, of the algorithms in the policy (section 11). Added to an
    existing state/ folder if missing, so switching tokens.sign to ML-DSA-87 creates keys/jwt-mldsa87.key.

    pyca/cryptography writes ML-DSA private keys in the seed-only form (32 bytes, RFC 9881), which OpenSSL reads too.
    """
    p.keys.mkdir(parents=True, exist_ok=True)
    for key_path, pub_path, make in (
        (p.jwt_mldsa_key, p.jwt_mldsa_pub, new_jwt_mldsa_key),
        (p.release_mldsa_key, p.release_mldsa_pub, new_release_mldsa_key),
    ):
        if force or not key_path.exists():
            key = make()
            _write_key(key_path, key)
            _write_pub(pub_path, key)


def load_private_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_public_key(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def internal_trust(root: Path | None = None) -> list[str]:
    """The names of the CAs in the internal trust bundle (pki/internal-ca.crt)."""
    certs = x509.load_pem_x509_certificates(paths(root).internal_ca_cert.read_bytes())
    return [c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value for c in certs]
