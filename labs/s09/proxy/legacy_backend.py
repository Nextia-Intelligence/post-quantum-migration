"""Lab 9.8: Harbor Ledger as a backend that is not ready for post-quantum TLS yet.

Both services run exactly as Harbor Ledger runs them (same handlers, same certificates, same mTLS check), with one
difference on purpose: every TLS context is pinned to X25519. That stands for a service you cannot upgrade this
quarter: an old runtime, an appliance, a vendor's binary. The lab puts a hybrid-TLS proxy in front of it and does
not touch this file.

    python3 labs/s09/proxy/legacy_backend.py            # API 127.0.0.1:8443, payments 127.0.0.1:9443
"""

from __future__ import annotations

import argparse
import ssl
import threading
import time

from harbor_ledger import pki, services, tls

# CRYPTO: the backend's key-exchange group, pinned to a classical group on purpose (a backend that is not ready)
LEGACY_GROUP = "X25519"


def pinned(ctx: ssl.SSLContext) -> ssl.SSLContext:
    ctx.set_ecdh_curve(LEGACY_GROUP)  # replaces the whole group list with this one group
    return ctx


def start(api_port: int = services.API_PORT, payments_port: int = services.PAYMENTS_PORT, host: str = "127.0.0.1"):
    """Start the API and the payments service on loopback. Returns (api_server, payments_server)."""
    pki.setup()
    payments = services.TLSServer((host, payments_port), services.PaymentsHandler, pinned(tls.payments_server()), "payments")
    handler = type("LegacyAPIHandler", (services.APIHandler,), {"payments_port": payments.server_address[1]})
    api = services.TLSServer((host, api_port), handler, pinned(tls.api_server()), "api")
    for server in (payments, api):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return api, payments


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--api-port", type=int, default=services.API_PORT)
    parser.add_argument("--payments-port", type=int, default=services.PAYMENTS_PORT)
    args = parser.parse_args()
    api, payments = start(args.api_port, args.payments_port)
    print(f"legacy backend (pinned to {LEGACY_GROUP}): API 127.0.0.1:{api.server_address[1]}, "
          f"payments 127.0.0.1:{payments.server_address[1]} (mTLS)", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
