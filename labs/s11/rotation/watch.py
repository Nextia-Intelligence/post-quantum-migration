"""Lab 11.4: call the API's /health over TLS every 50 ms and count the server certificates seen and the failures.

    python3 labs/s11/rotation/watch.py PORT SECONDS
"""

from __future__ import annotations

import socket
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
from cryptography import x509  # noqa: E402

from harbor_ledger import pki, tls  # noqa: E402

port, seconds = int(sys.argv[1]), float(sys.argv[2])
seen, failures, order = Counter(), Counter(), []
end = time.time() + seconds
while time.time() < end:
    try:
        ctx = tls.api_client()  # trusts the test root, so a new certificate from the same root is fine
        with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=2), server_hostname=pki.API_HOST) as s:
            serial = f"{x509.load_der_x509_certificate(s.getpeercert(binary_form=True)).serial_number:x}"[:16]
            s.sendall(f"GET /health HTTP/1.1\r\nHost: {pki.API_HOST}\r\nConnection: close\r\n\r\n".encode())
            status = s.recv(64).split(b"\r\n")[0].decode()
        if status != "HTTP/1.0 200 OK" and status != "HTTP/1.1 200 OK":
            failures[status] += 1
        else:
            seen[serial] += 1
            if serial not in order:
                order.append(serial)
    except Exception as exc:  # noqa: BLE001  (count every kind of failure)
        failures[type(exc).__name__] += 1
    time.sleep(0.05)
print(f"  requests: {sum(seen.values()) + sum(failures.values())}, failed: {sum(failures.values())}"
      + (f" {dict(failures)}" if failures else ""))
for serial in order:
    print(f"  certificate serial {serial}…: {seen[serial]} requests")
