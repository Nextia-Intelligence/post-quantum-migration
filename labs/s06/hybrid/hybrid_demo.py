"""Lab 6.3: a hybrid key exchange built by hand, the way X25519MLKEM768 lays out its bytes.

    make lab-6.3

TEACHING DEMO, NOT TLS. It copies the layout of the TLS 1.3 hybrid group X25519MLKEM768 (RFC 10024): the client
sends its ML-KEM-768 public key and an X25519 public key, the server answers with an ML-KEM ciphertext and its own
X25519 public key, and the shared secret is the ML-KEM secret followed by the X25519 secret (64 bytes). In TLS those
64 bytes go into the TLS 1.3 key schedule, which also hashes the whole handshake transcript. Here we use a small
HKDF combiner instead, and bind it to both key shares ourselves. For real traffic, use TLS (section 8) or a vetted
library construction, never this file.
"""

from __future__ import annotations

import subprocess

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
MLKEM_PUB, MLKEM_CT, X25519_PUB = 1184, 1088, 32
LABEL = b"Harbor Ledger lab 6.3 teaching combiner"


def client_hello() -> tuple[tuple[MLKEM768PrivateKey, X25519PrivateKey], bytes]:
    """The client's key share: ML-KEM-768 public key, then X25519 public key (ML-KEM first, as in X25519MLKEM768)."""
    mlkem, x25519 = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    share = mlkem.public_key().public_bytes_raw() + x25519.public_key().public_bytes(*RAW)
    return (mlkem, x25519), share


def server_hello(client_share: bytes) -> tuple[bytes, bytes]:
    """The server's answer: ML-KEM ciphertext, then its X25519 public key. Returns (server_share, shared_secret)."""
    assert len(client_share) == MLKEM_PUB + X25519_PUB
    peer_mlkem = MLKEM768PublicKey.from_public_bytes(client_share[:MLKEM_PUB])
    peer_x25519 = X25519PublicKey.from_public_bytes(client_share[MLKEM_PUB:])
    ss_mlkem, ciphertext = peer_mlkem.encapsulate()
    mine = X25519PrivateKey.generate()
    ss_x25519 = mine.exchange(peer_x25519)
    return ciphertext + mine.public_key().public_bytes(*RAW), ss_mlkem + ss_x25519


def client_finish(keys, server_share: bytes) -> bytes:
    mlkem, x25519 = keys
    ss_mlkem = mlkem.decapsulate(server_share[:MLKEM_CT])
    ss_x25519 = x25519.exchange(X25519PublicKey.from_public_bytes(server_share[MLKEM_CT:]))
    return ss_mlkem + ss_x25519


def combine(shared_secret: bytes, client_share: bytes, server_share: bytes) -> bytes:
    """Teaching combiner: one 32-byte key from both secrets, bound to both key shares (TLS uses its transcript)."""
    info = LABEL + client_share + server_share
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


def main() -> None:
    print("TEACHING DEMO, NOT TLS: the byte layout of X25519MLKEM768, with a small HKDF combiner.")

    print("\n== The hybrid groups in OpenSSL 3.5")
    print("$ openssl list -tls1_3 -tls-groups")
    groups = subprocess.run(["openssl", "list", "-tls1_3", "-tls-groups"], capture_output=True, text=True).stdout
    print("  ".join(g for g in groups.strip().split(":") if "MLKEM" in g), "(and the classical groups)")

    print("\n== 1. Client: key share")
    keys, client_share = client_hello()
    print(f"ML-KEM-768 public key {MLKEM_PUB} + X25519 public key {X25519_PUB} = {len(client_share)} bytes")

    print("\n== 2. Server: encapsulate + X25519")
    server_share, server_secret = server_hello(client_share)
    print(f"ML-KEM-768 ciphertext {MLKEM_CT} + X25519 public key {X25519_PUB} = {len(server_share)} bytes")

    print("\n== 3. Client: decapsulate + X25519")
    client_secret = client_finish(keys, server_share)
    print(f"shared secret = ML-KEM secret (32) || X25519 secret (32) = {len(client_secret)} bytes")
    print(f"  ML-KEM part: {client_secret[:32].hex()}")
    print(f"  X25519 part: {client_secret[32:].hex()}")
    print(f"client and server have the same 64 bytes: {client_secret == server_secret}")

    print("\n== 4. Combine (teaching demo: HKDF-SHA256 over both secrets, bound to both key shares)")
    key = combine(client_secret, client_share, server_share)
    print(f"session key: {key.hex()}")

    print("\n== 5. If one part is broken, the key still holds")
    attacker_x = client_secret[32:]                      # suppose X25519 is broken: the attacker has this part
    guess = combine(bytes(32) + attacker_x, client_share, server_share)
    print(f"attacker knows the X25519 part, not the ML-KEM part -> right key: {guess == key}")
    attacker_m = client_secret[:32]                      # suppose ML-KEM is broken instead
    guess = combine(attacker_m + bytes(32), client_share, server_share)
    print(f"attacker knows the ML-KEM part, not the X25519 part -> right key: {guess == key}")
    print("Only an attacker who breaks BOTH gets the key.")


if __name__ == "__main__":
    main()
