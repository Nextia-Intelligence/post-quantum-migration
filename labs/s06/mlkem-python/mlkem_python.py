"""Lab 6.2: ML-KEM in Python with pyca/cryptography, and together with the OpenSSL command line.

    make lab-6.2
    python3 labs/s06/mlkem-python/mlkem_python.py      # inside `make shell`, or with LOCAL=1

Part 1 is the API: generate, encapsulate, decapsulate, and the key bytes. Part 2 swaps keys and ciphertexts with
the `openssl` command, in both directions. Files stay in state/lab-6.2/.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM1024PrivateKey

REPO = Path(__file__).resolve().parents[3]


def openssl(*args: str, cwd: Path) -> None:
    print("$ openssl " + " ".join(args))
    out = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"openssl failed:\n{out.stderr}")


def part1() -> None:
    print("== Part 1: the API")
    private_key = MLKEM768PrivateKey.generate()          # the receiver
    public_key = private_key.public_key()                 # what the receiver publishes
    shared_secret, ciphertext = public_key.encapsulate()  # the sender: secret first, then ciphertext
    recovered = private_key.decapsulate(ciphertext)       # the receiver
    print(f"public key:    {len(public_key.public_bytes_raw()):>5} bytes")
    print(f"ciphertext:    {len(ciphertext):>5} bytes  (send this)")
    print(f"shared secret: {len(shared_secret):>5} bytes  (keep this: use it as a key)")
    print(f"decapsulate gives the same secret: {recovered == shared_secret}")

    print()
    seed = private_key.private_bytes_raw()
    again = MLKEM768PrivateKey.from_seed_bytes(seed)
    print(f"private_bytes_raw(): {len(seed)} bytes, the seed (d and z) that FIPS 203 lets you store")
    print(f"from_seed_bytes(seed) gives the same key: {again.public_key().public_bytes_raw() == public_key.public_bytes_raw()}")
    pem = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    print(f"private key as PEM (PKCS#8): {len(pem)} bytes, seed form only")
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    loaded = serialization.load_der_public_key(der)
    print(f"public key as DER (SubjectPublicKeyInfo): {len(der)} bytes = {len(public_key.public_bytes_raw())} "
          f"+ {len(der) - len(public_key.public_bytes_raw())} that name the algorithm; loads as {type(loaded).__name__}")
    try:
        serialization.load_der_public_key(public_key.public_bytes_raw())
    except ValueError:
        print("the raw 1184 bytes alone: ValueError (nothing says which algorithm they are)")

    print()
    try:
        private_key.decapsulate(ciphertext[:-1])
    except ValueError as exc:
        print(f"ciphertext one byte short: ValueError: {exc}")
    changed = bytearray(ciphertext)
    changed[100] ^= 1
    print(f"one bit changed: no exception, same secret: {private_key.decapsulate(bytes(changed)) == shared_secret}")

    print()
    big = MLKEM1024PrivateKey.generate().public_key()
    _, ct = big.encapsulate()
    print(f"ML-KEM-1024: public key {len(big.public_bytes_raw())} bytes, ciphertext {len(ct)} bytes "
          "(pyca has 768 and 1024, no 512)")


def part2(w: Path) -> None:
    print("\n== Part 2: Python and the OpenSSL CLI")
    print("-- a: the CLI makes the key (seed-only), Python decapsulates")
    openssl("genpkey", "-algorithm", "ML-KEM-768", "-provparam", "ml-kem.output_formats=seed-only", "-out", "cli.key", cwd=w)
    openssl("pkey", "-in", "cli.key", "-pubout", "-out", "cli.pub", cwd=w)
    openssl("pkeyutl", "-encap", "-pubin", "-inkey", "cli.pub", "-out", "cli.ct", "-secret", "cli.secret", cwd=w)
    cli_key = serialization.load_pem_private_key((w / "cli.key").read_bytes(), password=None)
    secret = cli_key.decapsulate((w / "cli.ct").read_bytes())
    print(f"Python loaded {type(cli_key).__name__}; same secret as the CLI: {secret == (w / 'cli.secret').read_bytes()}")

    print("-- b: Python makes the key and encapsulates, the CLI decapsulates")
    py_key = MLKEM768PrivateKey.generate()
    (w / "py.key").write_bytes(py_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    py_secret, py_ct = py_key.public_key().encapsulate()
    (w / "py.ct").write_bytes(py_ct)
    openssl("pkeyutl", "-decap", "-inkey", "py.key", "-in", "py.ct", "-secret", "py-cli.secret", cwd=w)
    print(f"same secret as Python: {(w / 'py-cli.secret').read_bytes() == py_secret}")


def main() -> None:
    print(f"pyca/cryptography {cryptography.__version__}, backend {backend.openssl_version_text()}")
    print()
    part1()
    state = Path(os.environ.get("HARBOR_STATE", REPO / "state"))
    w = (state if state.is_absolute() else REPO / state) / "lab-6.2"
    w.mkdir(parents=True, exist_ok=True)
    part2(w)


if __name__ == "__main__":
    main()
