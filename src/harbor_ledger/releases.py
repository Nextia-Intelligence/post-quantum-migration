"""Release signing: every Harbor Ledger release file ships with a detached signature.

Cryptography in this file:
- RSA-3072 signature, PSS padding with SHA-256 (MGF1-SHA256, salt length = digest length).
- The release file itself is identified by its SHA-256 hash.

Customers verify with the public key in state/keys/release-rsa3072.pub, or with the OpenSSL CLI:

    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \\
        -verify state/keys/release-rsa3072.pub -signature FILE.sig FILE
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from . import REPO_ROOT, __version__, pki, state_dir

# CRYPTO: release signature algorithm
RELEASE_HASH = hashes.SHA256


def RELEASE_PADDING():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


FIXED_MTIME = 1798761600  # 2027-01-01: the same source always gives the same bytes


def build(out_dir: Path | None = None) -> Path:
    """Pack src/harbor_ledger into a reproducible .tar.gz and return its path."""
    out_dir = out_dir or state_dir() / "releases"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"harbor-ledger-{__version__}.tar.gz"
    src = REPO_ROOT / "src" / "harbor_ledger"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(src.rglob("*.py")):
            info = tar.gettarinfo(str(path), arcname=str(path.relative_to(src.parent)))
            info.mtime, info.uid, info.gid, info.uname, info.gname, info.mode = FIXED_MTIME, 0, 0, "", "", 0o644
            with path.open("rb") as fh:
                tar.addfile(info, fh)
    target.write_bytes(gzip.compress(buf.getvalue(), mtime=FIXED_MTIME))
    return target


def sign(release: Path, private_key=None) -> Path:
    """Write RELEASE.sig next to the release file."""
    private_key = private_key or pki.load_private_key(pki.paths().release_key)
    # CRYPTO: RSA-PSS-SHA256 signature
    signature = private_key.sign(release.read_bytes(), RELEASE_PADDING(), RELEASE_HASH())
    sig_path = release.with_name(release.name + ".sig")
    sig_path.write_bytes(signature)
    return sig_path


def verify(release: Path, signature: Path | None = None, public_key=None) -> bool:
    public_key = public_key or pki.load_public_key(pki.paths().release_pub)
    signature = signature or release.with_name(release.name + ".sig")
    try:
        public_key.verify(signature.read_bytes(), release.read_bytes(), RELEASE_PADDING(), RELEASE_HASH())
        return True
    except InvalidSignature:
        return False


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
