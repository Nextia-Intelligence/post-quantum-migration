"""Call Harbor Ledger's API like a customer, every 100 ms, until a stop file appears; then print the totals.

    python3 labs/s13/mtls/calls.py PORT STOPFILE

Each call is GET /invoices/INV-2041, so the API calls the payments service over mTLS every time: a failure on the
internal link is a failed call here. Used by labs/s13/mtls.sh while the internal chain is rotated.
"""

from __future__ import annotations

import http.client
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from harbor_ledger import pki, tls, tokens  # noqa: E402


def call(port: int, token: str) -> bool:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn = http.client.HTTPConnection(pki.API_HOST, port)
    conn.sock = tls.api_client().wrap_socket(raw, server_hostname=pki.API_HOST)
    try:
        conn.request("GET", "/invoices/INV-2041", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        body = json.loads(resp.read())
        return resp.status == 200 and body.get("payment", {}).get("invoice") == "INV-2041"
    finally:
        conn.close()


def main(port: int, stop: Path) -> None:
    token = tokens.issue("ana.costa@harborledger.example", "accountant")
    ok = failed = 0
    while not stop.exists():
        try:
            good = call(port, token)
        except Exception:  # a refused handshake, a reset, a timeout: all count
            good = False
        ok, failed = ok + good, failed + (not good)
        time.sleep(0.1)
    print(f"  calls to /invoices/INV-2041 (each one calls payments over mTLS): {ok + failed}, failed: {failed}")


if __name__ == "__main__":
    main(int(sys.argv[1]), Path(sys.argv[2]))
