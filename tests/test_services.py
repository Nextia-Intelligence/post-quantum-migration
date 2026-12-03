"""Start both services on free ports and talk to them over real TLS and mTLS."""

import json
import socket
import ssl

import pytest

from harbor_ledger import pki, services, tls, tokens

TOKEN_USER = "ana.costa@harborledger.example"


@pytest.fixture(scope="module")
def running():
    quiet, services.log = services.log, lambda name, message: None  # keep test output clean
    api, payments = services.start(api_port=0, payments_port=0, api_host="127.0.0.1")
    yield api.server_address[1], payments.server_address[1]
    api.shutdown()
    payments.shutdown()
    services.log = quiet


def get(port, path, ctx, hostname, headers=""):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    with ctx.wrap_socket(raw, server_hostname=hostname) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\n{headers}Connection: close\r\n\r\n".encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
        info = (s.version(), s.cipher()[0])
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), json.loads(body), info


def test_health_over_tls13(running):
    status, body, (version, _) = get(running[0], "/health", tls.api_client(), pki.API_HOST)
    assert status == 200 and body["status"] == "ok" and version == "TLSv1.3"


def test_invoice_needs_a_token(running):
    status, _, _ = get(running[0], "/invoices/INV-2041", tls.api_client(), pki.API_HOST)
    assert status == 401


def test_invoice_with_token_includes_payment_from_mtls_service(running):
    auth = f"Authorization: Bearer {tokens.issue(TOKEN_USER, 'accountant')}\r\n"
    status, body, _ = get(running[0], "/invoices/INV-2041", tls.api_client(), pki.API_HOST, auth)
    assert status == 200
    assert body["customer"] == "Marlow Fisheries Ltd" and body["payment"]["status"] == "paid"


def test_payments_requires_client_certificate(running):
    ctx = ssl.create_default_context(cafile=str(pki.paths().internal_ca_cert))
    with pytest.raises((ssl.SSLError, ConnectionResetError, json.JSONDecodeError, ValueError)):
        get(running[1], "/payments/INV-2041", ctx, pki.PAYMENTS_HOST)


def test_payments_accepts_the_api_client_certificate(running):
    assert services.fetch_payment("INV-2042", port=running[1])["status"] == "open"


def group_of(port, ctx, hostname=pki.API_HOST):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    with ctx.wrap_socket(raw, server_hostname=hostname) as s:
        return tls.negotiated_group(s)


def test_api_negotiates_the_hybrid_group(running):
    # Section 8: X25519MLKEM768 first (Harbor Ledger's own client, and OpenSSL 3.5's default client).
    assert tls.KEY_EXCHANGE_GROUPS == "X25519MLKEM768:X25519"
    assert group_of(running[0], tls.api_client()) == "X25519MLKEM768"
    default = ssl.create_default_context(cafile=str(pki.paths().api_ca_cert))
    assert group_of(running[0], default) == "X25519MLKEM768"


def test_payments_mtls_uses_the_hybrid_group(running):
    assert group_of(running[1], tls.payments_client(), pki.PAYMENTS_HOST) == "X25519MLKEM768"


def test_client_that_only_offers_x25519_still_connects(running):
    ctx = tls.api_client()
    tls.set_groups(ctx, "X25519")
    assert group_of(running[0], ctx) == "x25519"


def test_client_that_only_offers_p256_cannot_connect(running):
    # The API accepts X25519MLKEM768 and X25519 only. A client offering only P-256 fails the handshake.
    ctx = tls.api_client()
    tls.set_groups(ctx, "P-256")
    with pytest.raises(ssl.SSLError):
        get(running[0], "/health", ctx, pki.API_HOST)


def test_set_groups_rejects_an_unknown_group():
    with pytest.raises(ValueError):
        tls.set_groups(tls.api_client(), "X25519MLKEM999")
