from cryptography.hazmat.primitives.asymmetric import mldsa

from harbor_ledger import pki, releases


def test_build_is_reproducible(tmp_path):
    a = releases.build(tmp_path / "a")
    b = releases.build(tmp_path / "b")
    assert a.read_bytes() == b.read_bytes()


def test_sign_and_verify(tmp_path):
    release = releases.build(tmp_path)
    sig = releases.sign(release)
    assert sig.name.endswith(".mldsa65.sig")
    assert sig.stat().st_size == 3309          # FIPS 204: ML-DSA-65 signature
    legacy = releases.signature_paths(release)[1]
    assert legacy.stat().st_size == 384        # RSA-3072: 3072 bits = 384 bytes
    assert releases.verify(release)


def test_modified_release_fails(tmp_path):
    release = releases.build(tmp_path)
    releases.sign(release)
    release.write_bytes(release.read_bytes() + b"\0")
    assert not releases.verify(release)
    assert not releases.verify(release, allow_legacy=True)


def test_signature_needs_the_release_context(tmp_path):
    release = releases.build(tmp_path)
    key = pki.load_private_key(pki.paths().release_mldsa_key)
    sig_path, _ = releases.signature_paths(release)
    sig_path.write_bytes(key.sign(release.read_bytes()))                 # same key, empty context
    assert not releases.verify(release)
    sig_path.write_bytes(key.sign(release.read_bytes(), b"harbor-ledger-token"))   # same key, another purpose
    assert not releases.verify(release)


def test_missing_ml_dsa_signature_is_a_failure_not_a_fallback(tmp_path):
    """Downgrade: deleting the ML-DSA file must not make the verifier fall back to RSA."""
    release = releases.build(tmp_path)
    sig, legacy = releases.sign(release), releases.signature_paths(release)[1]
    sig.unlink()
    assert legacy.exists()
    assert not releases.verify(release)
    assert releases.verify(release, allow_legacy=True)   # only an old verifier, by explicit choice


def test_another_key_fails(tmp_path):
    release = releases.build(tmp_path)
    releases.sign(release, private_key=mldsa.MLDSA65PrivateKey.generate())
    assert not releases.verify(release)
