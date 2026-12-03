"""The sample data. All companies and people are fictional.

Harbor Ledger keeps every invoice and payment record for ten years (see `retain_until`).
"""

INVOICES = {
    "INV-2041": {
        "id": "INV-2041",
        "customer": "Marlow Fisheries Ltd",
        "amount": "4820.00",
        "currency": "EUR",
        "issued": "2026-11-02",
        "due": "2026-12-02",
        "retain_until": "2036-11-02",
    },
    "INV-2042": {
        "id": "INV-2042",
        "customer": "Kestrel Marine Supply",
        "amount": "1275.50",
        "currency": "EUR",
        "issued": "2026-11-09",
        "due": "2026-12-09",
        "retain_until": "2036-11-09",
    },
    "INV-2043": {
        "id": "INV-2043",
        "customer": "Saltmarsh Logistics",
        "amount": "9310.00",
        "currency": "EUR",
        "issued": "2026-10-15",
        "due": "2026-11-14",
        "retain_until": "2036-10-15",
    },
}

# Kept by the internal payments service, not by the public API.
PAYMENTS = {
    "INV-2041": {"invoice": "INV-2041", "status": "paid", "paid_on": "2026-11-28", "method": "SEPA transfer"},
    "INV-2042": {"invoice": "INV-2042", "status": "open", "paid_on": None, "method": None},
    "INV-2043": {"invoice": "INV-2043", "status": "overdue", "paid_on": None, "method": None},
}

USERS = {
    "ana.costa@harborledger.example": {"role": "accountant"},
    "ben.okafor@harborledger.example": {"role": "admin"},
}

# Partners that receive signed webhooks when an invoice is paid.
PARTNERS = {
    "tidewater": {"name": "Tidewater Supplies", "url": "https://hooks.tidewater.example/harbor"},
}
