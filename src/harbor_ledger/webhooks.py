"""Partner webhooks: when an invoice is paid, Harbor Ledger notifies partners with a signed request.

Cryptography in this file:
- HMAC-SHA256 with a 32-byte secret shared with each partner.
- Signed string: "<timestamp>.<body>", so an old request cannot be replayed later.
- Header: Harbor-Signature: t=<timestamp>,v1=<hex HMAC>
- Comparison in constant time (hmac.compare_digest).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time

from . import crypto_policy, pki

# CRYPTO: webhook MAC: policy webhooks.mac
WEBHOOK_MAC = crypto_policy.hmac_hash()
HEADER = "Harbor-Signature"
TOLERANCE_SECONDS = 300


class WebhookError(Exception):
    pass


def secret_for(partner: str) -> bytes:
    return bytes.fromhex(pki.paths().webhook_secret(partner).read_text().strip())


def event(invoice_id: str, status: str = "paid") -> bytes:
    return json.dumps({"type": f"invoice.{status}", "invoice": invoice_id}, separators=(",", ":")).encode()


def sign(body: bytes, secret: bytes, timestamp: int | None = None) -> str:
    timestamp = int(time.time()) if timestamp is None else timestamp
    mac = hmac.new(secret, f"{timestamp}.".encode() + body, WEBHOOK_MAC).hexdigest()
    return f"t={timestamp},v1={mac}"


def verify(body: bytes, header: str, secret: bytes, now: int | None = None) -> None:
    """Raise WebhookError unless the header is a fresh, valid signature of this body."""
    try:
        parts = dict(item.split("=", 1) for item in header.split(","))
        timestamp, received = int(parts["t"]), parts["v1"]
    except (ValueError, KeyError) as exc:
        raise WebhookError("malformed signature header") from exc
    now = int(time.time()) if now is None else now
    if abs(now - timestamp) > TOLERANCE_SECONDS:
        raise WebhookError("timestamp outside tolerance")
    expected = hmac.new(secret, f"{timestamp}.".encode() + body, WEBHOOK_MAC).hexdigest()
    if not hmac.compare_digest(expected, received):
        raise WebhookError("bad signature")
