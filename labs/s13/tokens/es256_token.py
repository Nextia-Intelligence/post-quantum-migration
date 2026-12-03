"""Print a session token signed the way Harbor Ledger did before section 7: ES256 (ECDSA P-256 over SHA-256).

    python3 labs/s13/tokens/es256_token.py

Harbor Ledger has no ES256 key or code any more (section 13), so the lab makes its own key, here, for this one
token. The claims are valid for another hour, so the only reason to refuse it is its algorithm.
"""

from __future__ import annotations

import base64
import json
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def es256_token(user: str = "ana.costa@harborledger.example") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = int(time.time())
    header = {"alg": "ES256", "typ": "JWT"}
    claims = {"iss": "https://api.harborledger.example", "sub": user, "role": "accountant", "iat": now, "exp": now + 3600}
    signing_input = b64(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64(json.dumps(claims, separators=(",", ":")).encode())
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return signing_input + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


if __name__ == "__main__":
    print(es256_token())
