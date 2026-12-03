"""TLS settings for every connection Harbor Ledger makes or accepts.

Cryptography in this file (the version and the groups come from config/crypto-policy.toml since section 11; today):
- Public API: TLS 1.3 only. Key exchange: the hybrid group X25519MLKEM768 (ML-KEM-768 + X25519, RFC 10024),
  with X25519 kept as the fallback for clients that do not offer post-quantum groups yet.
  ECDSA P-256 server certificate (signatures are section 7).
- Payments service (internal): mutual TLS (mTLS). TLS 1.3, the same key-exchange groups, ML-DSA-65 certificates
  on both sides since section 13 (RSA-2048 before), client certificate required and checked against the internal
  trust bundle (pki/internal-ca.crt: one CA, or two while the internal chain is rotated).
- Cipher suites: the OpenSSL defaults for TLS 1.3 (AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM).

Before section 8 the group was pinned to X25519 with `set_ecdh_curve("X25519")`. That method takes one classic
curve name, so it cannot set a hybrid group or a list. Python 3.15 added `SSLContext.set_groups()`; on older
Python (the lab image has 3.12) `set_groups()` below calls the same OpenSSL function directly.
"""

from __future__ import annotations

import ctypes
import ssl

from . import crypto_policy, pki

# CRYPTO: TLS protocol version: policy tls.min_version
MIN_TLS_VERSION = crypto_policy.tls_min_version()
# CRYPTO: TLS key-exchange groups, most preferred first: policy tls.groups, in OpenSSL's list format
KEY_EXCHANGE_GROUPS = crypto_policy.tls_groups()


def _base(purpose: ssl.Purpose, groups: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(purpose)
    ctx.minimum_version = MIN_TLS_VERSION
    set_groups(ctx, groups or KEY_EXCHANGE_GROUPS)
    return ctx


def api_server(p: pki.Paths | None = None, groups: str | None = None) -> ssl.SSLContext:
    """The public HTTPS endpoint, api.harborledger.example. groups: another group list, for a canary (section 12.3)."""
    p = p or pki.paths()
    ctx = _base(ssl.Purpose.CLIENT_AUTH, groups)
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
    """One line about a finished handshake, for logs: version, cipher suite, key-exchange group."""
    cipher, version, _bits = tls_sock.cipher()
    group = negotiated_group(tls_sock)
    return f"{version} {cipher}" + (f" {group}" if group else "")


def certificate_summary(cert_path) -> str:
    """"serial 1a2b3c4d…, ECDSA P-256, valid until 2027-03-03" for a PEM certificate file."""
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(open(cert_path, "rb").read())
    kind = pki.key_type(cert.public_key())
    return f"serial {cert.serial_number:x}"[:23] + f"…, {kind}, valid until {cert.not_valid_after_utc:%Y-%m-%d}"


def peer_key_type(tls_sock: ssl.SSLSocket) -> str | None:
    """The key type of the certificate the other side presented, e.g. "ML-DSA-65" (None: no certificate)."""
    from cryptography import x509
    der = tls_sock.getpeercert(binary_form=True)
    return pki.key_type(x509.load_der_x509_certificate(der).public_key()) if der else None


def peer_name(tls_sock: ssl.SSLSocket) -> str | None:
    cert = tls_sock.getpeercert()
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


# ------------------------------------------------------------------ key-exchange groups

def set_groups(ctx: ssl.SSLContext, groups: str) -> None:
    """Set the key-exchange groups of a context, e.g. "X25519MLKEM768:X25519".

    Python 3.15+: SSLContext.set_groups(). Older Python: OpenSSL's SSL_CTX_set1_groups_list(), the call that
    nginx's ssl_ecdh_curve and curl's --curves make too. Raises ValueError for a group OpenSSL does not know.
    """
    if hasattr(ctx, "set_groups"):
        ctx.set_groups(groups)
        return
    if _openssl().SSL_CTX_ctrl(_ctx_pointer(ctx), _SSL_CTRL_SET_GROUPS_LIST, 0, groups.encode()) != 1:
        raise ValueError(f"OpenSSL rejected the group list {groups!r} (needs OpenSSL 3.5 or later under Python's ssl)")


def negotiated_group(tls_sock: ssl.SSLSocket) -> str | None:
    """The key-exchange group of a finished handshake, e.g. "X25519MLKEM768"."""
    if hasattr(tls_sock, "group"):
        return tls_sock.group()
    lib = _openssl()
    ssl_ptr = _ssl_pointer(tls_sock)
    if ssl_ptr is None or not hasattr(lib, "SSL_get0_group_name"):
        return None
    name = lib.SSL_get0_group_name(ssl_ptr)
    return name.decode() if name else None


# Python before 3.15 does not hand out its OpenSSL objects, so we read them from the ssl module's C structs
# (PySSLContext and PySSLSocket in CPython's Modules/_ssl.c) and check them before use.
_SSL_CTRL_SET_GROUPS_LIST = 92       # SSL_CTX_set1_groups_list() is SSL_CTX_ctrl(ctx, 92, 0, list)
_SSL_CTRL_GET_MIN_PROTO_VERSION = 130
_lib = None


def _openssl():
    global _lib
    if _lib is None:
        import _ssl
        lib = ctypes.CDLL(_ssl.__file__)  # the libssl that Python's ssl module is linked against
        lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
        lib.SSL_CTX_ctrl.restype = ctypes.c_long
        lib.SSL_get_version.argtypes = [ctypes.c_void_p]
        lib.SSL_get_version.restype = ctypes.c_char_p
        if hasattr(lib, "SSL_get0_group_name"):  # OpenSSL 3.2+
            lib.SSL_get0_group_name.argtypes = [ctypes.c_void_p]
            lib.SSL_get0_group_name.restype = ctypes.c_char_p
        _lib = lib
    return _lib


def _ctx_pointer(ctx: ssl.SSLContext) -> int:
    ptr = ctypes.c_void_p.from_address(id(ctx) + object.__basicsize__).value  # PySSLContext.ctx
    lib = _openssl()
    expected = max(int(ctx.minimum_version), 0)  # Python's MINIMUM_SUPPORTED (-2) is OpenSSL's 0
    if not ptr or lib.SSL_CTX_ctrl(ptr, _SSL_CTRL_GET_MIN_PROTO_VERSION, 0, None) != expected:
        raise RuntimeError("cannot reach OpenSSL from this Python; use Python 3.15+ (SSLContext.set_groups)")
    return ptr


def _ssl_pointer(tls_sock: ssl.SSLSocket) -> int | None:
    obj = getattr(tls_sock, "_sslobj", None)
    if obj is None:
        return None
    ptr = ctypes.c_void_p.from_address(id(obj) + object.__basicsize__ + ctypes.sizeof(ctypes.c_void_p)).value  # PySSLSocket.ssl
    if not ptr or _openssl().SSL_get_version(ptr).decode() != tls_sock.version():
        return None
    return ptr
