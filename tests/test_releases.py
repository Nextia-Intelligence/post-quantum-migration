from harbor_ledger import releases


def test_build_is_reproducible(tmp_path):
    a = releases.build(tmp_path / "a")
    b = releases.build(tmp_path / "b")
    assert a.read_bytes() == b.read_bytes()


def test_sign_and_verify(tmp_path):
    release = releases.build(tmp_path)
    sig = releases.sign(release)
    assert sig.stat().st_size == 384  # RSA-3072: 3072 bits = 384 bytes
    assert releases.verify(release)


def test_modified_release_fails(tmp_path):
    release = releases.build(tmp_path)
    releases.sign(release)
    release.write_bytes(release.read_bytes() + b"\0")
    assert not releases.verify(release)
