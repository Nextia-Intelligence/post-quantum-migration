"""Try to load a PEM private key with pyca/cryptography and say what happened.

    python3 labs/s06/mlkem-cli/load_key.py KEY.pem
"""

import sys

from cryptography.hazmat.primitives.serialization import load_pem_private_key

path = sys.argv[1]
try:
    key = load_pem_private_key(open(path, "rb").read(), password=None)
    print(f"{path}: loaded {type(key).__name__}")
except ValueError as exc:
    print(f"{path}: ValueError: {exc}")
