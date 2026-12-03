from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa

from harbor_ledger import pki


def load(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def test_public_api_chain_is_ecdsa_p256(lab_keys):
    ca, leaf = load(lab_keys.api_ca_cert), load(lab_keys.api_server_cert)
    assert isinstance(leaf.public_key(), ec.EllipticCurvePublicKey)
    assert leaf.public_key().curve.name == "secp256r1"
    assert leaf.issuer == ca.subject
    leaf.verify_directly_issued_by(ca)
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert pki.API_HOST in sans.get_values_for_type(x509.DNSName)


def test_internal_chain_is_rsa_2048(lab_keys):
    ca = load(lab_keys.internal_ca_cert)
    for path in (lab_keys.payments_cert, lab_keys.api_client_cert):
        cert = load(path)
        assert isinstance(cert.public_key(), rsa.RSAPublicKey)
        assert cert.public_key().key_size == 2048
        cert.verify_directly_issued_by(ca)


def test_private_keys_are_not_world_readable(lab_keys):
    for path in (lab_keys.api_server_key, lab_keys.release_key, lab_keys.backup_key, lab_keys.backup_kem_key):
        assert path.stat().st_mode & 0o077 == 0


def test_setup_keeps_existing_keys(lab_keys):
    before = lab_keys.api_server_key.read_bytes()
    pki.setup()
    assert lab_keys.api_server_key.read_bytes() == before


def test_ml_dsa_signing_keys_are_seed_only(lab_keys):
    for key_path in (lab_keys.jwt_mldsa_key, lab_keys.release_mldsa_key):
        key = pki.load_private_key(key_path)
        assert isinstance(key, mldsa.MLDSA65PrivateKey)
        assert len(key.private_bytes_raw()) == 32           # the seed (RFC 9881 "seed" form)
        assert key_path.stat().st_mode & 0o077 == 0
        assert len(pki.load_public_key(key_path.with_suffix(".pub")).public_bytes_raw()) == 1952


def test_setup_adds_missing_ml_dsa_keys(lab_keys):
    lab_keys.jwt_mldsa_key.unlink()
    pki.setup()
    assert lab_keys.jwt_mldsa_key.exists()
