"""Lab 8.4 clients: one TLS handshake per key-exchange setting, and the split Client Hello test.

    python3 labs/s08/hello-size/clients.py handshakes PORT
    python3 labs/s08/hello-size/clients.py split PORT

`handshakes` connects once per setting in CLIENTS and prints what was negotiated.

`split` sends the Client Hello in two writes, 100 bytes and then the rest after half a second, as a slow network or a
middlebox can deliver it. A correct server waits for the rest (RFC 8446 allows a handshake message across records,
and TCP never promises that one read returns one message). Idea from https://tldr.fail.
"""

from __future__ import annotations

import socket
import ssl
import sys
import time

from harbor_ledger import pki, tls

# (label, group list or None for OpenSSL 3.5's defaults)
CLIENTS = [
    ("X25519 only, like lab 3.6", "X25519"),
    ("X25519MLKEM768 first (Harbor Ledger's client)", tls.KEY_EXCHANGE_GROUPS),
    ("OpenSSL 3.5 defaults: X25519MLKEM768 + X25519 shares", None),
    ("SecP384r1MLKEM1024 first (lab 8.6)", "SecP384r1MLKEM1024:X25519MLKEM768"),
]


def context(groups: str | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki.paths().api_ca_cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if groups:
        tls.set_groups(ctx, groups)
    return ctx


def handshake(port: int, groups: str | None) -> str:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    with context(groups).wrap_socket(raw, server_hostname=pki.API_HOST) as s:
        return tls.describe(s)


def split(port: int) -> None:
    ctx = context(None)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    conn = ctx.wrap_bio(incoming, outgoing, server_hostname=pki.API_HOST)
    try:
        conn.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = outgoing.read()
    print(f"  Client Hello record: {len(hello)} bytes")
    print(f"  write 1: {len(hello[:100])} bytes, then wait 0.5 s")
    sock.sendall(hello[:100])
    time.sleep(0.5)
    print(f"  write 2: {len(hello[100:])} bytes")
    sock.sendall(hello[100:])
    while True:
        data = sock.recv(65536)
        if not data:
            print("  result: the server closed the connection (a buggy server or middlebox does this)")
            return
        incoming.write(data)
        try:
            conn.do_handshake()
            break
        except ssl.SSLWantReadError:
            pass
        finally:
            if outgoing.pending:
                sock.sendall(outgoing.read())
    if outgoing.pending:
        sock.sendall(outgoing.read())
    cipher, version, _ = conn.cipher()
    print(f"  result: handshake complete, {version} {cipher}")
    sock.close()


def main(argv: list[str]) -> None:
    if len(argv) < 2 or argv[0] not in ("handshakes", "split"):
        sys.exit(__doc__)
    port = int(argv[1])
    if argv[0] == "split":
        split(port)
        return
    for label, groups in CLIENTS:
        print(f"  {label:<55} -> {handshake(port, groups)}")


if __name__ == "__main__":
    main(sys.argv[1:])
