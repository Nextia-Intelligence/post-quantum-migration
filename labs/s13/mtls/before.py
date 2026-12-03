"""Give a lab state/ the internal mTLS chain Harbor Ledger had before section 13: RSA-2048 keys, RSA signatures.

    HARBOR_STATE=state/s13/mtls python3 labs/s13/mtls/before.py

`harbor setup` makes an ML-DSA-65 chain since section 13. The capstone moves a running system from the old chain to
the new one, so the lab first puts the old chain back: the same names, the same files, and no CA key on disk (the
s12 setup did not keep one).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from harbor_ledger import pki  # noqa: E402


def rsa_2048():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def main() -> None:
    p = pki.setup()
    ca_key = rsa_2048()
    ca = pki._ca("Harbor Ledger Internal CA", ca_key, days=3650)
    pay_key, cli_key = rsa_2048(), rsa_2048()
    pay = pki._leaf(pki.PAYMENTS_HOST, pay_key, ca, ca_key, dns=[pki.PAYMENTS_HOST, "localhost"], server=True)
    cli = pki._leaf(pki.API_CLIENT_NAME, cli_key, ca, ca_key, dns=[pki.API_CLIENT_NAME], server=False)
    pki._write_cert(p.internal_ca_cert, ca)
    pki._write_cert(p.payments_cert, pay)
    pki._write_key(p.payments_key, pay_key)
    pki._write_cert(p.api_client_cert, cli)
    pki._write_key(p.api_client_key, cli_key)
    p.internal_ca_key.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
