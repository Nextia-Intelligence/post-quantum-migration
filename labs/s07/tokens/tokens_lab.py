"""Lab 7.3: Harbor Ledger's session tokens, ES256 and ML-DSA-65 side by side.

    make lab-7.3

Part 1 issues one token with each algorithm for the same user and prints the sizes. Part 2 verifies both, as the
API does during the transition window, and shows what the verifier refuses. Part 3 measures signing and verifying
speed on your machine (your numbers will differ from the video).
"""

from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

from harbor_ledger import pki, tokens  # noqa: E402

USER = "ana.costa@harborledger.example"
COOKIE_LIMIT = 4096  # RFC 6265, section 6.1: browsers should support at least 4096 bytes per cookie


def parts(token: str) -> list[str]:
    return token.split(".")


def show(label: str, token: str) -> None:
    h, c, s = parts(token)
    header = json.loads(base64.urlsafe_b64decode(h + "=="))
    sig = base64.urlsafe_b64decode(s + "==")
    print(f"{label}")
    print(f"  header     {json.dumps(header, separators=(',', ':'))}")
    print(f"  signature  {len(sig):,} bytes -> {len(s):,} characters in base64url")
    print(f"  token      {len(token):,} characters (header {len(h)}, claims {len(c)}, signature {len(s):,})")
    print(f"  {token[:60]}...{token[-12:]}")


def attempt(label: str, token: str) -> None:
    try:
        tokens.verify(token)
        print(f"  {label:<44} accepted")
    except tokens.TokenError as exc:
        print(f"  {label:<44} rejected: {exc}")


def rate(fn, seconds: float = 0.5) -> float:
    n, start = 0, time.perf_counter()
    while (elapsed := time.perf_counter() - start) < seconds:
        fn()
        n += 1
    return n / elapsed


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def main() -> None:
    if "ES256" not in tokens.ACCEPTED_ALGS:
        print("Lab 7.3 shows the ES256 transition of section 7. Section 13 (the capstone) ended it: Harbor Ledger no")
        print("longer accepts ES256 tokens and has no ES256 key. To run this lab as lecture 7.3 shows it:")
        print("  git checkout s07-solution    (any tag from s07 to s12 works; git checkout main to come back)")
        return
    pki.setup()
    p = pki.paths()
    es_key = pki.load_private_key(p.jwt_key)
    ml_key = pki.load_private_key(p.jwt_mldsa_key)

    print("== Part 1: one token each, same user and claims")
    now = int(time.time())
    old = tokens.issue(USER, "accountant", private_key=es_key, now=now)
    new = tokens.issue(USER, "accountant", now=now)
    show("ES256 (the old key, kept for the transition)", old)
    show("ML-DSA-65 (now)", new)
    print(f"  ML-DSA-65 token / ES256 token: {len(new) / len(old):.1f} times longer")
    for label, t in (("ES256", old), ("ML-DSA-65", new)):
        cookie = len("session=") + len(t)
        verdict = "fits" if cookie <= COOKIE_LIMIT else "does NOT fit"
        print(f"  as a cookie 'session=<token>': {cookie:,} bytes, {verdict} in {COOKIE_LIMIT:,} bytes ({label})")

    print()
    print(f"== Part 2: verify, as the API does during the transition (accepted algorithms: {', '.join(tokens.ACCEPTED_ALGS)})")
    attempt("ML-DSA-65 token", new)
    attempt("ES256 token (still in its one-hour life)", old)
    h, c, s = parts(new)
    kid = json.loads(base64.urlsafe_b64decode(h + "=="))["kid"]
    attempt('"alg": "none", no signature', f"{b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{c}.")
    attempt('"alg": "ES256" with the ML-DSA key id', f"{b64(json.dumps({'alg': 'ES256', 'kid': kid, 'typ': 'JWT'}).encode())}.{c}.{s}")
    attempt("signed by a key we do not know", tokens.issue(USER, "admin", private_key=mldsa.MLDSA65PrivateKey.generate()))
    forged = json.loads(base64.urlsafe_b64decode(c + "=="))
    forged["role"] = "admin"
    attempt('claims changed to "role": "admin"', f"{h}.{b64(json.dumps(forged, separators=(',', ':')).encode())}.{s}")

    print()
    print("== Part 3: speed on this machine (pyca/cryptography; your numbers will differ)")
    es_pub, ml_pub = es_key.public_key(), ml_key.public_key()
    for label, key, pub in (("ES256", es_key, es_pub), ("ML-DSA-65", ml_key, ml_pub)):
        sign = rate(lambda: tokens.issue(USER, "accountant", private_key=key, now=now))
        token = tokens.issue(USER, "accountant", private_key=key, now=now)
        verify = rate(lambda: tokens.verify(token, public_key=pub, now=now))
        print(f"  {label:<10} issue {sign:>8,.0f} tokens/s    verify {verify:>8,.0f} tokens/s")


if __name__ == "__main__":
    main()
