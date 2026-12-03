"""Scan one TLS endpoint with `openssl s_client`, for when sslyze cannot (lab 10.3, since section 13).

    python3 labs/s10/probe_tls.py --save state/scan/probe-payments.json HOST PORT IP CAFILE [CERT KEY]

Since the capstone (section 13) the payments service's mTLS uses ML-DSA-65 certificates. sslyze 7.0.0 presents a
client certificate through its nassl client, which is built on OpenSSL 1.1.1 and cannot load an ML-DSA key, so it
stops before it scans. OpenSSL 3.5 can. This script asks the same questions sslyze asks (TLS versions, TLS 1.3
cipher suites, key-exchange groups, the certificate) one handshake at a time, and writes the same fields as
read_sslyze.py, so lab 10.4 reads either.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

from cryptography import x509

from read_sslyze import TLS13_IDS, show

GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
          "X25519", "X448", "P-256", "P-384", "P-521"]
VERSIONS = [("-tls1_2", "TLS 1.2"), ("-tls1_3", "TLS 1.3")]


def handshake(target: list[str], *opts: str) -> str:
    out = subprocess.run(["openssl", "s_client", *target, *opts], input="", capture_output=True, text=True, timeout=10)
    return out.stdout + out.stderr


def probe(host: str, port: int, ip: str, ca: str, cert: str | None, key: str | None) -> dict:
    target = ["-connect", f"{ip}:{port}", "-servername", host, "-CAfile", ca] + (["-cert", cert, "-key", key] if cert else [])
    versions = [label for opt, label in VERSIONS if re.search(r"Cipher is (?!\(NONE\))", handshake(target, opt))]
    suites = [s for s in TLS13_IDS if f"Cipher is {s}" in handshake(target, "-tls1_3", "-ciphersuites", s)]
    groups = []
    for g in GROUPS:
        m = re.search(r"Negotiated TLS1\.3 group: (\S+)", handshake(target, "-tls1_3", "-groups", g))
        if m and m.group(1) != "<NULL>":  # <NULL>: the server refused that group
            groups.append(m.group(1))
    pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", handshake(target, "-tls1_3", "-showcerts"), re.S)
    c = x509.load_pem_x509_certificate(pem.group(0).encode())
    pub = c.public_key()
    kind = type(pub).__name__.replace("PublicKey", "")
    kind = re.sub(r"^MLDSA(\d\d)$", r"ML-DSA-\1", kind)
    sig = c.signature_algorithm_oid
    return {
        "host": host, "port": port, "ip": ip, "role": "harbor-ledger", "tls_versions": versions,
        "cipher_suites": [{"name": s, "id": TLS13_IDS[s]} for s in suites],
        "groups": groups, "post_quantum_groups": [g for g in groups if "MLKEM" in g.upper()],
        "certificate": {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
                        "key": kind, "signature": getattr(sig, "_name", "") if getattr(sig, "_name", "Unknown OID") != "Unknown OID" else sig.dotted_string,
                        "not_after": f"{c.not_valid_after_utc:%Y-%m-%d}"},
        "scanner": "openssl s_client (probe_tls.py)",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", type=Path, required=True)
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("ip")
    ap.add_argument("ca")
    ap.add_argument("cert", nargs="?")
    ap.add_argument("key", nargs="?")
    a = ap.parse_args()
    ep = probe(a.host, a.port, a.ip, a.ca, a.cert, a.key)
    a.save.write_text(json.dumps({"endpoint": ep}, indent=2) + "\n")
    show(ep)


if __name__ == "__main__":
    main()
