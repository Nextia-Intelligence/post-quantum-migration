"""The two services: the public API (HTTPS) and the internal payments service (mTLS).

Standard library for the servers (http.server) and the internal call (http.client); pyca/cryptography only to name
the key type of a client certificate in the log.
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

from cryptography import x509

from . import __version__, crypto_policy, pki, tls, tokens
from .data import INVOICES, PAYMENTS

API_PORT = 8443
PAYMENTS_PORT = 9443


class TLSServer(ThreadingHTTPServer):
    """An HTTP server that runs the TLS handshake in the worker thread of each connection.

    Section 12.3: while a rollout flag is on, `canary` holds a second TLS context and the share of new connections
    that get it. Every log line of a connection then ends with rollout=canary or rollout=stable.
    """

    daemon_threads = True

    def __init__(self, address, handler, context: ssl.SSLContext, name: str):
        self.context, self.name = context, name
        self.canary: tuple[ssl.SSLContext, int] | None = None
        self._connections = 0
        self._count_lock = threading.Lock()
        super().__init__(address, handler)

    def pick_context(self) -> tuple[ssl.SSLContext, str | None]:
        """The context for the next connection and its variant ("canary", "stable", or None when no flag is on).

        Connection n is in the canary when n * percent / 100 passes a whole number, so 25% is every fourth
        connection. A real service picks by something stable (a customer, an instance) so a client stays on one
        side; the lab spreads connections evenly so the numbers are the same on every run.
        """
        canary = self.canary
        if canary is None:
            return self.context, None
        context, percent = canary
        with self._count_lock:
            n = self._connections
            self._connections += 1
        if (n + 1) * percent // 100 > n * percent // 100:
            return context, "canary"
        return self.context, "stable"

    def finish_request(self, request, client_address):
        context, variant = self.pick_context()
        tag = f" rollout={variant}" if variant else ""
        try:
            tls_sock = context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log(self.name, f"handshake failed from {client_address[0]}: {exc.__class__.__name__}: {exc}{tag}")
            return
        tls_sock.harbor_rollout = tag  # read by JSONHandler.log_message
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
        rollout = getattr(self.connection, "harbor_rollout", "")
        log(self.server.name, f"{self.command} {self.path} -> {args[1]} ({tls.describe(self.connection)}){rollout}")


# ------------------------------------------------------------------ payments service (internal, mTLS)

class PaymentsHandler(JSONHandler):
    def log_message(self, fmt, *args):  # section 13: which client certificate came in, and its key type
        log(self.server.name, f"{self.command} {self.path} -> {args[1]} ({tls.describe(self.connection)}) "
                              f"client {tls.peer_name(self.connection)} ({tls.peer_key_type(self.connection)})")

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


def apply_rollout(api: TLSServer) -> None:
    """Read the [rollout] flag from the policy file again and build the canary context (section 12.3).

    percent = 0 (or no [rollout] section) turns the canary off: that is the rollback, and it needs no restart.
    If the flag cannot be read or its groups are refused, nothing changes and the error is logged.
    """
    was_on = api.canary is not None
    try:
        r = crypto_policy.rollout()
        context = tls.api_server(groups=":".join(r["value"])) if r and r["percent"] > 0 else None
    except (crypto_policy.PolicyError, ssl.SSLError, OSError, ValueError) as exc:
        log(api.name, f"rollout not changed: {exc}")
        return
    with api._count_lock:
        api._connections = 0
        api.canary = (context, r["percent"]) if context else None
    if context:
        log(api.name, f"rollout on: {r['setting']} = {':'.join(r['value'])} for {r['percent']}% of new connections")
    elif was_on:
        log(api.name, f"rollout off: every new connection uses tls.groups = {tls.KEY_EXCHANGE_GROUPS}")


def reload_api(api: TLSServer) -> None:
    """SIGHUP: the API certificate (section 11.4) and the rollout flag (section 12.3)."""
    reload_api_certificate(api)
    apply_rollout(api)


def reload_payments(payments: TLSServer) -> bool:
    """SIGHUP (section 13): the payments service's certificate and the internal trust bundle, for new connections.

    Rotating the internal chain (rotation.py) changes these files three times: publish (a second CA in the trust
    bundle), switch (a certificate from the new CA), retire (the old CA leaves the bundle). The API's client side
    reads the files for every call, so only the payments server needs the signal. Broken files: keep the old context.
    """
    try:
        context = tls.payments_server()
    except (ssl.SSLError, OSError, ValueError) as exc:
        log(payments.name, f"certificate reload failed, still serving the old certificate: {exc}")
        return False
    payments.context = context
    cert = x509.load_pem_x509_certificate(pki.paths().payments_cert.read_bytes())
    log(payments.name, f"certificate reloaded: {pki.key_type(cert.public_key())}; trusts: {', '.join(pki.internal_trust())}")
    return True


def start(api_port: int = API_PORT, payments_port: int = PAYMENTS_PORT, api_host: str = "0.0.0.0"):
    """Start both services in background threads. Returns (api_server, payments_server)."""
    payments = TLSServer(("127.0.0.1", payments_port), PaymentsHandler, tls.payments_server(), "payments")
    handler = type("BoundAPIHandler", (APIHandler,), {"payments_port": payments.server_address[1]})
    api = TLSServer((api_host, api_port), handler, tls.api_server(), "api")
    apply_rollout(api)
    for server in (payments, api):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return api, payments
