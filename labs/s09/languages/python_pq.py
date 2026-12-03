"""Lab 9.3: post-quantum cryptography from Python, in the systems you run today.

Three things a Python developer needs to know:
1. TLS (the ssl module) gets the hybrid group from the OpenSSL that Python is linked to, as long as nothing pins
   a group. Python before 3.15 cannot set a hybrid group by name; 3.15 added SSLContext.set_groups().
2. ML-KEM and ML-DSA as an API come from pyca/cryptography (48.0.0 or later after a plain pip install).
3. SLH-DSA is not in pyca/cryptography yet (51.0.0); use the OpenSSL CLI or another library for it.

    make lab-9.3
"""

from __future__ import annotations

import socket
import ssl
import subprocess
import sys
import threading

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from harbor_ledger import pki


def section(title: str) -> None:
    print(f"\n== {title}")


def serve_once(ctx: ssl.SSLContext) -> int:
    """A Python TLS server that accepts one handshake on a free port. Returns the port."""
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def run():
        conn, _ = listener.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls_sock:
                tls_sock.recv(1)
        except (ssl.SSLError, OSError):
            pass
        listener.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def group_seen_by_openssl_client(port: int) -> str:
    out = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}"], input="", capture_output=True,
                         text=True, timeout=10).stdout
    for line in out.splitlines():
        if line.startswith(("Negotiated TLS1.3 group", "Peer Temp Key")):
            return line.strip()
    return "no group line"


def server_context(pin: str | None = None) -> ssl.SSLContext:
    p = pki.setup()
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(p.api_server_cert, p.api_server_key)
    if pin:
        ctx.set_ecdh_curve(pin)
    return ctx


def main() -> None:
    section("1. Which OpenSSL does Python use?")
    print(f"Python {sys.version.split()[0]}, ssl module: {ssl.OPENSSL_VERSION}")
    print(f"cryptography {cryptography.__version__}, its own OpenSSL: {backend.openssl_version_text()}")

    section("2. TLS with the ssl module: no pin, then a pin")
    row = lambda label, result: print(f"{label:38} -> {result}")
    row("server: ssl.create_default_context()", group_seen_by_openssl_client(serve_once(server_context())))
    row('server: + ctx.set_ecdh_curve("X25519")', group_seen_by_openssl_client(serve_once(server_context("X25519"))))
    ctx = ssl.create_default_context()
    try:
        ctx.set_ecdh_curve("X25519MLKEM768")
    except ValueError as exc:
        row('ctx.set_ecdh_curve("X25519MLKEM768")', f"ValueError: {exc}")
    row("hasattr(ctx, 'set_groups')  (3.15+)", hasattr(ctx, "set_groups"))

    section("3. ML-KEM-768 and ML-DSA-65 with pyca/cryptography")
    private_key = MLKEM768PrivateKey.generate()
    shared_secret, ciphertext = private_key.public_key().encapsulate()
    print(f"MLKEM768PrivateKey.generate(); public_key().encapsulate() -> secret {len(shared_secret)} bytes, "
          f"ciphertext {len(ciphertext)} bytes")
    print(f"private_key.decapsulate(ciphertext) == secret -> {private_key.decapsulate(ciphertext) == shared_secret}")
    signer = MLDSA65PrivateKey.generate()
    signature = signer.sign(b"INV-2041", b"harbor-ledger")
    print(f"MLDSA65PrivateKey.generate().sign(data, context) -> signature {len(signature)} bytes")

    section("4. SLH-DSA in pyca/cryptography?")
    import cryptography.hazmat.primitives.asymmetric as asym
    import pkgutil
    names = sorted(m.name for m in pkgutil.iter_modules(asym.__path__))
    print("asymmetric modules:", ", ".join(names))
    print("slhdsa module:", "yes" if "slhdsa" in names else "no (use the OpenSSL CLI, lab 7.4)")


if __name__ == "__main__":
    main()
