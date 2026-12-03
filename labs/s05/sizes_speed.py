"""Lab 5.9: sizes and speed of the classical and post-quantum algorithms, measured on your machine.

Part 1 makes a key pair for each algorithm with the OpenSSL command line, then measures the public key, the
ciphertext (KEMs) or the signature, in bytes. Part 2 runs `openssl speed` for each algorithm.

    make lab-5.9                       # in the lab image
    python3 labs/s05/sizes_speed.py --seconds 3    # longer runs, steadier numbers

Sizes are fixed by the standards. Speeds depend on your CPU, so your numbers will differ from the video.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

MESSAGE = b'{"id": "INV-2041", "amount": "4820.00"}\n'

# (label, OpenSSL algorithm name, kind)
KEMS = [("X25519", "X25519", "dh"), ("ML-KEM-768", "ML-KEM-768", "kem")]
SIGS = [
    ("ECDSA P-256", "EC", "ecdsa"),
    ("Ed25519", "ED25519", "raw"),
    ("ML-DSA-65", "ML-DSA-65", "raw"),
    ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", "raw"),
    ("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", "raw"),
]
# (label, `openssl speed` argument, names of the columns we keep)
SPEED = [
    ("X25519", "ecdhx25519", ["key agreements/s"]),
    ("ML-KEM-768", "ML-KEM-768", ["keygens/s", "encaps/s", "decaps/s"]),
    ("ECDSA P-256", "ecdsap256", ["sign/s", "verify/s"]),
    ("Ed25519", "ed25519", ["sign/s", "verify/s"]),
    ("ML-DSA-65", "ML-DSA-65", ["keygens/s", "sign/s", "verify/s"]),
    ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", ["keygens/s", "sign/s", "verify/s"]),
    ("SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", ["keygens/s", "sign/s", "verify/s"]),
]


def openssl(*args: str, cwd: Path) -> str:
    out = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"openssl {' '.join(args)} failed:\n{out.stderr}")
    return out.stdout


def genkey(alg: str, name: str, w: Path) -> None:
    extra = ["-pkeyopt", "ec_paramgen_curve:P-256"] if alg == "EC" else []
    openssl("genpkey", "-algorithm", alg, *extra, "-out", f"{name}.key", cwd=w)
    openssl("pkey", "-in", f"{name}.key", "-pubout", "-outform", "DER", "-out", f"{name}.pub.der", cwd=w)
    openssl("pkey", "-in", f"{name}.key", "-pubout", "-out", f"{name}.pub", cwd=w)


def raw_public_key(name: str, w: Path) -> int:
    """Bytes of the public key itself: the BIT STRING inside the DER SubjectPublicKeyInfo, minus its unused-bits byte."""
    tree = openssl("asn1parse", "-inform", "DER", "-in", f"{name}.pub.der", cwd=w)
    lengths = [int(m) for m in re.findall(r"l=\s*(\d+) prim: BIT STRING", tree)]
    return lengths[-1] - 1


def sizes(w: Path) -> None:
    print("== Part 1: sizes in bytes (fixed by the standards)")
    print()
    print(f"{'Key exchange':<20}{'public key':>12}{'sent back':>12}{'shared secret':>15}")
    for label, alg, kind in KEMS:
        name = label.lower()
        genkey(alg, name, w)
        pub = raw_public_key(name, w)
        if kind == "dh":
            # Diffie-Hellman: the other side sends its own public key back; both derive the secret.
            genkey(alg, name + "-peer", w)
            openssl("pkeyutl", "-derive", "-inkey", f"{name}.key", "-peerkey", f"{name}-peer.pub", "-out", f"{name}.secret", cwd=w)
            back = raw_public_key(name + "-peer", w)
        else:
            # KEM: the other side encapsulates to our public key and sends a ciphertext back.
            openssl("pkeyutl", "-encap", "-pubin", "-inkey", f"{name}.pub", "-out", f"{name}.ct", "-secret", f"{name}.secret", cwd=w)
            back = (w / f"{name}.ct").stat().st_size
        secret = (w / f"{name}.secret").stat().st_size
        print(f"{label:<20}{pub:>12,}{back:>12,}{secret:>15,}")
    print()
    (w / "invoice.json").write_bytes(MESSAGE)
    print(f"{'Signature':<20}{'public key':>12}{'signature':>12}")
    for label, alg, kind in SIGS:
        name = re.sub(r"\W+", "-", label.lower())
        genkey(alg, name, w)
        pub = raw_public_key(name, w)
        if kind == "ecdsa":
            openssl("dgst", "-sha256", "-sign", f"{name}.key", "-out", f"{name}.sig", "invoice.json", cwd=w)
        else:
            openssl("pkeyutl", "-sign", "-rawin", "-inkey", f"{name}.key", "-in", "invoice.json", "-out", f"{name}.sig", cwd=w)
        sig = (w / f"{name}.sig").stat().st_size
        note = "  (DER encoded: varies by a byte or two)" if kind == "ecdsa" else ""
        print(f"{label:<20}{pub:>12,}{sig:>12,}{note}")


def speed_row(arg: str, seconds: int, w: Path) -> list[float]:
    out = subprocess.run(["openssl", "speed", "-seconds", str(seconds), arg], cwd=w, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"openssl speed {arg} failed:\n{out.stderr}")
    table = out.stdout.split("CPUINFO", 1)[-1]
    key = {"ecdhx25519": "(X25519)", "ecdsap256": "(nistp256)", "ed25519": "(Ed25519)"}.get(arg, arg)
    line = next(l for l in table.splitlines() if key in l)
    # The row has times per operation ("0.000022s") and then operations per second ("45792.9"): keep the second kind.
    return [float(t) for t in line.split(key, 1)[1].split() if re.fullmatch(r"\d+(\.\d+)?", t)]


def speed(seconds: int, w: Path) -> None:
    print("== Part 2: operations per second on this machine (openssl speed, "
          f"{seconds} s per operation; your numbers will differ)")
    print()
    for label, arg, cols in SPEED:
        nums = speed_row(arg, seconds, w)[-len(cols):]
        cells = "".join(f"{c:>18} {n:>9,.0f}" for c, n in zip(cols, nums))
        print(f"{label:<20}{cells}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--seconds", type=int, default=1, help="seconds per operation for openssl speed (default 1)")
    p.add_argument("--sizes-only", action="store_true", help="skip the speed part")
    a = p.parse_args()
    print(openssl("version", cwd=Path.cwd()).strip())
    print()
    with tempfile.TemporaryDirectory(prefix="lab-5.9-") as d:
        w = Path(d)
        sizes(w)
        if not a.sizes_only:
            print()
            speed(a.seconds, w)


if __name__ == "__main__":
    main()
