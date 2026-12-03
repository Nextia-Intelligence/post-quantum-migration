"""Release signing: every Harbor Ledger release file ships with detached signatures.

Cryptography in this file:
- Main signature (section 7): ML-DSA-65 (FIPS 204), pure mode, with the context string "harbor-ledger-release".
  The context binds the signature to its purpose: a signature made by the same key for anything else (with another
  context) never verifies as a release signature. Written to FILE.mldsa65.sig (3309 bytes).
- Legacy signature, during the transition: RSA-3072, PSS padding with SHA-256 (MGF1-SHA256, salt length = digest
  length), written to FILE.sig, so customers whose verifiers are not upgraded yet can still check releases.
- Verification requires the ML-DSA signature. The RSA one alone is accepted only when the caller asks for it
  (allow_legacy=True): otherwise an attacker who can forge RSA would just delete the ML-DSA file (a downgrade).
- The release file itself is identified by its SHA-256 hash.
- Since section 11 the algorithm, the context and the legacy signature come from config/crypto-policy.toml
  ([releases]). The signature file name carries the algorithm (FILE.mldsa65.sig), so a verifier knows what it has.

Customers verify with the public key in state/keys/release-mldsa65.pub, or with the OpenSSL CLI (3.5 or newer):

    openssl pkeyutl -verify -rawin -pubin -inkey state/keys/release-mldsa65.pub \\
        -pkeyopt hexcontext-string:686172626f722d6c65646765722d72656c65617365 \\
        -in FILE -sigfile FILE.mldsa65.sig

(the hex is "harbor-ledger-release"). Legacy RSA check:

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

from . import REPO_ROOT, __version__, crypto_policy, pki, state_dir

# CRYPTO: release signature algorithm and its FIPS 204 context string: policy releases.sign, releases.context
RELEASE_ALG = crypto_policy.POLICY["releases"]["sign"]
RELEASE_CONTEXT = crypto_policy.POLICY["releases"]["context"].encode()
SIG_SUFFIX = f".{crypto_policy.file_tag(RELEASE_ALG)}.sig"

# CRYPTO: legacy release signature (RSA-3072 PSS SHA-256): policy releases.legacy_sign. Set it to "" there when
# customers have upgraded.
SIGN_LEGACY_RSA = bool(crypto_policy.POLICY["releases"]["legacy_sign"])
LEGACY_SUFFIX = ".sig"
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


def signature_paths(release: Path) -> tuple[Path, Path]:
    """(ML-DSA signature, legacy RSA signature) next to the release file."""
    return release.with_name(release.name + SIG_SUFFIX), release.with_name(release.name + LEGACY_SUFFIX)


def sign(release: Path, private_key=None, legacy_key=None) -> Path:
    """Write FILE.mldsa65.sig (and, during the transition, the legacy FILE.sig). Return the ML-DSA signature path."""
    private_key = private_key or pki.load_private_key(pki.paths().release_mldsa_key)
    data = release.read_bytes()
    sig_path, legacy_path = signature_paths(release)
    # CRYPTO: ML-DSA signature (policy releases.sign) with a context string
    sig_path.write_bytes(private_key.sign(data, RELEASE_CONTEXT))
    if SIGN_LEGACY_RSA:
        legacy_key = legacy_key or pki.load_private_key(pki.paths().release_key)
        # CRYPTO: legacy RSA-PSS-SHA256 signature
        legacy_path.write_bytes(legacy_key.sign(data, RELEASE_PADDING(), RELEASE_HASH()))
    return sig_path


def verify(release: Path, signature: Path | None = None, public_key=None, *, allow_legacy: bool = False,
           legacy_public_key=None) -> bool:
    """True if the ML-DSA signature is valid. With allow_legacy=True and no ML-DSA signature, check the RSA one."""
    sig_path, legacy_path = signature_paths(release)
    sig_path = signature or sig_path
    data = release.read_bytes()
    if sig_path.exists():
        public_key = public_key or pki.load_public_key(pki.paths().release_mldsa_pub)
        try:
            public_key.verify(sig_path.read_bytes(), data, RELEASE_CONTEXT)
            return True
        except InvalidSignature:
            return False
    if not allow_legacy or not legacy_path.exists():
        return False
    legacy_public_key = legacy_public_key or pki.load_public_key(pki.paths().release_pub)
    try:
        legacy_public_key.verify(legacy_path.read_bytes(), data, RELEASE_PADDING(), RELEASE_HASH())
        return True
    except InvalidSignature:
        return False


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
