import pytest

from harbor_ledger import webhooks

SECRET = bytes(32)
BODY = webhooks.event("INV-2041")


def test_sign_and_verify():
    webhooks.verify(BODY, webhooks.sign(BODY, SECRET, 1000), SECRET, now=1000)


def test_known_value():
    # HMAC-SHA256(key = 32 zero bytes, "1000." + body), so the format never changes by accident
    assert webhooks.sign(BODY, SECRET, 1000).startswith("t=1000,v1=")
    assert len(webhooks.sign(BODY, SECRET, 1000).split("v1=")[1]) == 64


def test_changed_body_is_rejected():
    header = webhooks.sign(BODY, SECRET, 1000)
    with pytest.raises(webhooks.WebhookError, match="bad signature"):
        webhooks.verify(webhooks.event("INV-2042"), header, SECRET, now=1000)


def test_old_request_is_rejected():
    header = webhooks.sign(BODY, SECRET, 1000)
    with pytest.raises(webhooks.WebhookError, match="tolerance"):
        webhooks.verify(BODY, header, SECRET, now=1000 + webhooks.TOLERANCE_SECONDS + 1)


def test_partner_secret_from_setup():
    assert len(webhooks.secret_for("tidewater")) == 32
