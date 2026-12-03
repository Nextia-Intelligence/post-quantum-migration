"""Lab 11.1: where Harbor Ledger already names its algorithms, next to the data they protect.

    python3 labs/s11/agility/identifiers.py

Crypto agility needs two things in the data itself: an identifier that says which algorithm (and key) produced it,
and code that reads that identifier instead of assuming. This lab prints the identifiers Harbor Ledger stores
today (a token header, a backup header, the release signature files) and the one place where the algorithm is
negotiated instead (TLS).
"""

from __future__ import annotations

import base64
import json
import socket
import ssl
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from harbor_ledger import backups, pki, releases, services, tls, tokens  # noqa: E402

pki.setup()


def b64url_json(part: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


print("== 1. A session token names its algorithm and its key (JWS header)")
token = tokens.issue("ana.costa@harborledger.example", "accountant")
print(f"  header: {json.dumps(b64url_json(token.split('.')[0]))}")
print("  the verifier looks the kid up in its own key list; the key decides the algorithm")

print("\n== 2. A backup names its format, cipher and key wrapping (header, bound as AAD)")
with tempfile.TemporaryDirectory() as tmp:
    path = backups.create(out=Path(tmp) / "lab.backup.json")
    header = json.loads(path.read_text())["header"]
    header.pop("created")
    print(f"  header: {json.dumps(header)}")
print(f"  formats this code reads: {', '.join(backups.READ_FORMATS)}")

print("\n== 3. A release carries one signature file per algorithm")
release = releases.build()
releases.sign(release)
for sig in releases.signature_paths(release):
    if sig.exists():
        print(f"  {sig.name:<42} {sig.stat().st_size:>5} bytes")

print("\n== 4. TLS negotiates: the client offers groups, the server picks one that both support")
api, payments = services.start(api_port=0, payments_port=0, api_host="127.0.0.1")
port = api.server_address[1]
print(f"  server groups (policy tls.groups): {tls.KEY_EXCHANGE_GROUPS}")
for label, groups in (("client offers X25519MLKEM768:X25519", "X25519MLKEM768:X25519"),
                      ("client offers X25519 only", "X25519")):
    ctx = tls.api_client()
    tls.set_groups(ctx, groups)
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname=pki.API_HOST) as s:
        print(f"  {label:<40} -> {tls.negotiated_group(s)}")
ctx = tls.api_client()
tls.set_groups(ctx, "P-256")
try:
    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname=pki.API_HOST):
        pass
except ssl.SSLError as exc:
    print(f"  {'client offers P-256 only':<40} -> refused ({exc.reason})")
api.shutdown()
payments.shutdown()
