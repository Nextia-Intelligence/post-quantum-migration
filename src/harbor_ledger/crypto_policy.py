"""One place for Harbor Ledger's cryptographic choices (section 11).

The choices are in config/crypto-policy.toml. This module reads that file and turns each algorithm NAME into the
code that implements it. The other modules ask this one ("a new key for the API certificates", "the token
algorithm") and never name an algorithm themselves, so changing an algorithm is a one-line change in the file.

- Names are the ones the standards use: JOSE "alg" names (ES256, ML-DSA-65), OpenSSL TLS group names
  (X25519MLKEM768), and FIPS names for keys (ECDSA-P256, RSA-2048, ML-DSA-87).
- An unknown name is an error when the file is loaded, not later, in the middle of a request.
- What is allowed at all is not decided here: config/crypto-rules.toml and scripts/crypto_check.py do that.
- Section 12.3: the [rollout] section is a flag. It gives one setting a new value on a share of new connections
  (the canary). It is the only part of the file a running server re-reads (rollout(), on SIGHUP).
"""

from __future__ import annotations

import hashlib
import os
import ssl
import tomllib
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from . import REPO_ROOT

DEFAULT_FILE = REPO_ROOT / "config" / "crypto-policy.toml"


def policy_file() -> Path:
    return Path(os.environ.get("HARBOR_CRYPTO_POLICY", DEFAULT_FILE))


# ------------------------------------------------------------------ the registry: names -> implementations

# CRYPTO: every key type Harbor Ledger can create. Adding an algorithm means adding one line here.
KEY_TYPES = {
    "ECDSA-P256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ECDSA-P384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "RSA-3072": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate,
    "ML-KEM-768": MLKEM768PrivateKey.generate,
}

# CRYPTO: JOSE signature algorithms for tokens -> the key type behind each one
# (ES256 left in section 13, when the transition ended: tokens.accept no longer names it.)
TOKEN_ALGS = {"ML-DSA-44": "ML-DSA-44", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87"}

# CRYPTO: release signature algorithms (the legacy RSA one is a fixed format, see releases.py)
RELEASE_ALGS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
LEGACY_RELEASE_ALGS = {"RSA-3072-PSS-SHA256": "RSA-3072 PSS SHA-256"}  # name -> how the CLI prints it

# CRYPTO: hashes for certificate signatures, and the hash inside an HMAC
CERT_HASHES = {"SHA-256": hashes.SHA256, "SHA-384": hashes.SHA384, "SHA-512": hashes.SHA512}
MACS = {"HMAC-SHA256": hashlib.sha256, "HMAC-SHA384": hashlib.sha384, "HMAC-SHA512": hashlib.sha512}

TLS_VERSIONS = {"TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}

# The backup formats this code can read; backups.py defines them. Only these can be written:
WRITABLE_BACKUP_FORMATS = {"harbor-backup-v2"}
# Section 13: v1 (AES-128-GCM, RSA-OAEP) is gone. Every v1 backup was upgraded first (labs/s13/backups.sh).
READABLE_BACKUP_FORMATS = {"harbor-backup-v2"}

ML_DSA_KEYS = (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey,
               mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)


class PolicyError(ValueError):
    pass


def _one_of(value, known, where: str):
    if value not in known:
        raise PolicyError(f"{where} = {value!r}: unknown here; known: {', '.join(sorted(known))}")
    return value


def load(path: Path | None = None) -> dict:
    """Read the policy file and check that every name in it is one this code implements."""
    path = Path(path) if path else policy_file()
    p = tomllib.loads(path.read_text())
    try:
        _one_of(p["tls"]["min_version"], TLS_VERSIONS, "tls.min_version")
        if not p["tls"]["groups"]:
            raise PolicyError("tls.groups is empty")
        for k in ("api_key", "internal_key"):
            _one_of(p["pki"][k], KEY_TYPES, f"pki.{k}")
        _one_of(p["pki"]["cert_hash"], CERT_HASHES, "pki.cert_hash")
        _one_of(p["tokens"]["sign"], TOKEN_ALGS, "tokens.sign")
        for alg in p["tokens"]["accept"]:
            _one_of(alg, TOKEN_ALGS, "tokens.accept")
        if p["tokens"]["sign"] not in p["tokens"]["accept"]:
            raise PolicyError("tokens.accept must include tokens.sign, or new tokens would not verify")
        _one_of(p["releases"]["sign"], RELEASE_ALGS, "releases.sign")
        if p["releases"]["legacy_sign"]:
            _one_of(p["releases"]["legacy_sign"], LEGACY_RELEASE_ALGS, "releases.legacy_sign")
        _one_of(p["backups"]["write"], WRITABLE_BACKUP_FORMATS, "backups.write")
        for fmt in p["backups"]["read"]:
            _one_of(fmt, READABLE_BACKUP_FORMATS, "backups.read")
        _one_of(p["webhooks"]["mac"], MACS, "webhooks.mac")
        if "rollout" in p:
            _check_rollout(p["rollout"])
    except KeyError as exc:
        raise PolicyError(f"{path}: missing setting {exc}") from exc
    p["_file"] = str(path)
    return p


# Settings that a flag can change per connection: the server builds a second TLS context for the canary.
ROLLOUT_SETTINGS = {"tls.groups"}


def _check_rollout(r: dict) -> None:
    _one_of(r["setting"], ROLLOUT_SETTINGS, "rollout.setting")
    if not isinstance(r["value"], list) or not r["value"]:
        raise PolicyError("rollout.value: a non-empty list of TLS groups")
    percent = r["percent"]
    if not isinstance(percent, int) or not 0 <= percent <= 100:
        raise PolicyError(f"rollout.percent = {percent!r}: a whole number from 0 (off) to 100")


def rollout(path: Path | None = None) -> dict | None:
    """The [rollout] flag, read from the file again (a running server calls this on SIGHUP). None: no flag."""
    path = Path(path) if path else Path(POLICY["_file"])
    r = tomllib.loads(path.read_text()).get("rollout")
    if r is None:
        return None
    try:
        _check_rollout(r)
    except KeyError as exc:
        raise PolicyError(f"{path}: missing setting rollout.{exc.args[0]}") from exc
    return r


POLICY = load()


# ------------------------------------------------------------------ what the other modules ask for

def new_key(key_type: str):
    """A new private key of a type named in the policy, e.g. "ECDSA-P256" or "ML-DSA-65"."""
    return KEY_TYPES[key_type]()


def new_token_key(alg: str):
    return new_key(TOKEN_ALGS[alg])


def file_tag(alg: str) -> str:
    """How an algorithm appears in key file names: "ML-DSA-65" -> "mldsa65", "ES256" -> "es256"."""
    return alg.lower().replace("-", "")


def cert_hash():
    return CERT_HASHES[POLICY["pki"]["cert_hash"]]()


def tls_min_version() -> ssl.TLSVersion:
    return TLS_VERSIONS[POLICY["tls"]["min_version"]]


def tls_groups() -> str:
    """The groups in OpenSSL's list format, e.g. "X25519MLKEM768:X25519"."""
    return ":".join(POLICY["tls"]["groups"])


def hmac_hash():
    return MACS[POLICY["webhooks"]["mac"]]


def summary() -> list[tuple[str, str]]:
    """(setting, value) for every choice, for `harbor policy`."""
    rows = []
    for section, values in POLICY.items():
        if section.startswith("_"):
            continue
        for key, value in values.items():
            rows.append((f"{section}.{key}", ", ".join(map(str, value)) if isinstance(value, list) else str(value)))
    return rows
