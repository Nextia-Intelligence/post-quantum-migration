"""The two services: the public API (HTTPS) and the internal payments service (mTLS).

Standard library only: http.server for the servers, http.client for the internal call.
The TLS settings are in tls.py, the tokens in tokens.py.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, pki, tls, tokens
from .data import INVOICES, PAYMENTS

API_PORT = 8443
PAYMENTS_PORT = 9443


class TLSServer(ThreadingHTTPServer):
    """An HTTP server that runs the TLS handshake in the worker thread of each connection."""

    daemon_threads = True

    def __init__(self, address, handler, context: ssl.SSLContext, name: str):
        self.context, self.name = context, name
        super().__init__(address, handler)

    def finish_request(self, request, client_address):
        try:
            tls_sock = self.context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log(self.name, f"handshake failed from {client_address[0]}: {exc.__class__.__name__}: {exc}")
            return
        try:
            self.RequestHandlerClass(tls_sock, client_address, self)
            tls_sock.unwrap()  # send close_notify, so the client sees a clean end of the connection
        except (ssl.SSLError, OSError):
            pass
        finally:
            tls_sock.close()

    def shutdown_request(self, request):
        pass  # the raw socket was handed to the TLS socket, which is closed above


def log(name: str, message: str) -> None:
    print(f"[{name}] {message}", file=sys.stderr, flush=True)


class JSONHandler(BaseHTTPRequestHandler):
    server_version = f"HarborLedger/{__version__}"
    sys_version = ""

    def send_json(self, status: int, body: dict) -> None:
        data = (json.dumps(body, indent=2) + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):  # one short line per request, with the TLS details
        log(self.server.name, f"{self.command} {self.path} -> {args[1]} ({tls.describe(self.connection)})")


# ------------------------------------------------------------------ payments service (internal, mTLS)

class PaymentsHandler(JSONHandler):
    def do_GET(self):
        caller = tls.peer_name(self.connection)
        if caller != pki.API_CLIENT_NAME:  # TLS already checked the chain; this checks who it is
            return self.send_json(403, {"error": f"client {caller!r} not allowed"})
        match = re.fullmatch(r"/payments/(INV-\d+)", self.path)
        if not match or match.group(1) not in PAYMENTS:
            return self.send_json(404, {"error": "not found"})
        self.send_json(200, PAYMENTS[match.group(1)])


def fetch_payment(invoice_id: str, port: int = PAYMENTS_PORT, context: ssl.SSLContext | None = None) -> dict:
    """Call the payments service over mTLS, as the API does for every invoice request."""
    context = context or tls.payments_client()
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn = http.client.HTTPConnection(pki.PAYMENTS_HOST, port)
    conn.sock = context.wrap_socket(raw, server_hostname=pki.PAYMENTS_HOST)
    try:
        conn.request("GET", f"/payments/{invoice_id}")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        if resp.status != 200:
            raise RuntimeError(f"payments service: {resp.status} {body}")
        return body
    finally:
        conn.close()


# ------------------------------------------------------------------ public API

class APIHandler(JSONHandler):
    payments_port = PAYMENTS_PORT

    def _claims(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.send_json(401, {"error": "missing bearer token"})
            return None
        try:
            return tokens.verify(auth.removeprefix("Bearer "))
        except tokens.TokenError as exc:
            self.send_json(401, {"error": str(exc)})
            return None

    def do_GET(self):
        if self.path == "/health":
            return self.send_json(200, {"status": "ok", "service": "harbor-ledger-api", "version": __version__})
        if self.path == "/invoices":
            if self._claims() is None:
                return
            return self.send_json(200, {"invoices": sorted(INVOICES)})
        match = re.fullmatch(r"/invoices/(INV-\d+)", self.path)
        if match:
            if self._claims() is None:
                return
            invoice = INVOICES.get(match.group(1))
            if invoice is None:
                return self.send_json(404, {"error": "not found"})
            payment = fetch_payment(invoice["id"], port=self.payments_port)
            return self.send_json(200, {**invoice, "payment": payment})
        self.send_json(404, {"error": "not found"})


def reload_api_certificate(api: TLSServer) -> bool:
    """Load the API's certificate and key again (after `harbor keys rotate api-cert`), for new connections only.

    The server keeps listening: open connections finish with the old context, the next handshake gets the new one.
    If the files cannot be loaded (a half-copied certificate, a key that does not match), keep the old context.
    """
    try:
        context = tls.api_server()
    except (ssl.SSLError, OSError, ValueError) as exc:
        log(api.name, f"certificate reload failed, still serving the old certificate: {exc}")
        return False
    api.context = context
    log(api.name, f"certificate reloaded: {tls.certificate_summary(pki.paths().api_server_cert)}")
    return True


def start(api_port: int = API_PORT, payments_port: int = PAYMENTS_PORT, api_host: str = "0.0.0.0"):
    """Start both services in background threads. Returns (api_server, payments_server)."""
    payments = TLSServer(("127.0.0.1", payments_port), PaymentsHandler, tls.payments_server(), "payments")
    handler = type("BoundAPIHandler", (APIHandler,), {"payments_port": payments.server_address[1]})
    api = TLSServer((api_host, api_port), handler, tls.api_server(), "api")
    for server in (payments, api):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return api, payments
