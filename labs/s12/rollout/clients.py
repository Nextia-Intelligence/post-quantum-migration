"""Lab 12.3: a mix of TLS clients calling the API's /health, one connection after another.

    python3 labs/s12/rollout/clients.py PORT CONNECTIONS

Three kinds of client take turns, like the clients of a real public API:
- OpenSSL 3.5 defaults: offers X25519MLKEM768 and X25519 (today's browsers and up-to-date libraries)
- X25519 only: an older client, for example a library on OpenSSL 3.0
- SecP384r1MLKEM1024 first: a client set up for a stricter profile (lecture 8.6), X25519MLKEM768 as its second group
Prints, per kind: connections, failures, and the group each successful handshake used (as the client saw it).
"""

from __future__ import annotations

import socket
import ssl
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
from harbor_ledger import pki, tls  # noqa: E402

KINDS = [
    ("OpenSSL 3.5 defaults", None),
    ("X25519 only (older client)", "X25519"),
    ("SecP384r1MLKEM1024 first", "SecP384r1MLKEM1024:X25519MLKEM768"),
]


def call(port: int, groups: str | None) -> tuple[str | None, str | None]:
    """One connection: (group, None) on success, (None, error) on failure."""
    ctx = ssl.create_default_context(cafile=str(pki.paths().api_ca_cert))
    if groups:
        tls.set_groups(ctx, groups)
    try:
        with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname=pki.API_HOST) as s:
            s.sendall(f"GET /health HTTP/1.1\r\nHost: {pki.API_HOST}\r\nConnection: close\r\n\r\n".encode())
            status = s.recv(64).split(b"\r\n")[0].decode()
            group = tls.negotiated_group(s)
        return (group, None) if status.endswith("200 OK") else (None, status)
    except (ssl.SSLError, OSError) as exc:
        return None, getattr(exc, "reason", None) or type(exc).__name__


def main() -> None:
    port, n = int(sys.argv[1]), int(sys.argv[2])
    seen = {name: Counter() for name, _ in KINDS}
    failed = {name: Counter() for name, _ in KINDS}
    for i in range(n):
        name, groups = KINDS[i % len(KINDS)]
        group, error = call(port, groups)
        (seen if group else failed)[name][group or error] += 1
    print(f"  {'client':<28} {'connections':>11} {'failed':>7}   group (as the client saw it)")
    for name, _ in KINDS:
        total = sum(seen[name].values()) + sum(failed[name].values())
        groups = ", ".join(f"{g} {k}" for g, k in seen[name].most_common()) or "-"
        errors = "".join(f"  [{e}]" for e in failed[name])
        print(f"  {name:<28} {total:>11} {sum(failed[name].values()):>7}   {groups}{errors}")


if __name__ == "__main__":
    main()
