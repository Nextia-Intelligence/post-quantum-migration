"""TLS settings for every connection Harbor Ledger makes or accepts.

Cryptography in this file:
- Public API: TLS 1.3 only, X25519 key exchange, ECDSA P-256 server certificate.
- Payments service (internal): mutual TLS (mTLS). TLS 1.3, X25519, RSA-2048 certificates on both sides,
  client certificate required and checked against the internal CA.
- Cipher suites: the OpenSSL defaults for TLS 1.3 (AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM).

The key-exchange group is pinned to X25519 here, as many configurations written before 2025 do.
Without the pin, OpenSSL 3.5 would already offer the hybrid post-quantum group X25519MLKEM768.
"""

from __future__ import annotations

import ssl

from . import pki

# CRYPTO: TLS protocol version
MIN_TLS_VERSION = ssl.TLSVersion.TLSv1_3
# CRYPTO: TLS key-exchange group
KEY_EXCHANGE_GROUP = "X25519"


def _base(purpose: ssl.Purpose) -> ssl.SSLContext:
    ctx = ssl.create_default_context(purpose)
    ctx.minimum_version = MIN_TLS_VERSION
    ctx.set_ecdh_curve(KEY_EXCHANGE_GROUP)
    return ctx


def api_server(p: pki.Paths | None = None) -> ssl.SSLContext:
    """The public HTTPS endpoint, api.harborledger.example."""
    p = p or pki.paths()
    ctx = _base(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(p.api_server_cert, p.api_server_key)
    return ctx


def api_client(p: pki.Paths | None = None) -> ssl.SSLContext:
    """What a customer's client uses: trusts the Harbor Ledger test root."""
    p = p or pki.paths()
    ctx = _base(ssl.Purpose.SERVER_AUTH)
    ctx.load_verify_locations(p.api_ca_cert)
    return ctx


def payments_server(p: pki.Paths | None = None) -> ssl.SSLContext:
    """The internal payments service: only accepts clients with a certificate from the internal CA."""
    p = p or pki.paths()
    ctx = _base(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(p.payments_cert, p.payments_key)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(p.internal_ca_cert)
    return ctx


def payments_client(p: pki.Paths | None = None) -> ssl.SSLContext:
    """The API calling the payments service: presents its own client certificate."""
    p = p or pki.paths()
    ctx = _base(ssl.Purpose.SERVER_AUTH)
    ctx.load_verify_locations(p.internal_ca_cert)
    ctx.load_cert_chain(p.api_client_cert, p.api_client_key)
    return ctx


def describe(tls_sock: ssl.SSLSocket) -> str:
    """One line about a finished handshake, for logs."""
    cipher, version, _bits = tls_sock.cipher()
    return f"{version} {cipher}"


def peer_name(tls_sock: ssl.SSLSocket) -> str | None:
    cert = tls_sock.getpeercert()
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None
