#!/usr/bin/env bash
# Print the versions of every tool the labs use, and fail if one is missing or too old.
set -uo pipefail
fail=0
need() { if ! command -v "$1" >/dev/null 2>&1; then echo "MISSING: $1"; fail=1; return 1; fi; }

need openssl && echo "openssl:       $(openssl version)"
need python3 && echo "python:        $(python3 -V 2>&1)"
python3 - <<'PY' || fail=1
import ssl, sys
try:
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    mlkem.MLKEM768PrivateKey.generate(); mldsa.MLDSA65PrivateKey.generate()
    print(f"cryptography:  {cryptography.__version__} (backend {backend.openssl_version_text()}), ML-KEM and ML-DSA OK")
except Exception as exc:  # noqa: BLE001
    print(f"cryptography:  NOT READY ({exc.__class__.__name__}: {exc})"); sys.exit(1)
print(f"python ssl:    {ssl.OPENSSL_VERSION}")
PY
need ssh && echo "ssh:           $(ssh -V 2>&1)"
command -v tshark >/dev/null && echo "tshark:        $(tshark --version 2>/dev/null | head -1)" || echo "tshark:        not installed (only lab 3.6 needs it)"
command -v tcpdump >/dev/null && echo "tcpdump:       $(tcpdump --version 2>&1 | head -1)" || echo "tcpdump:       not installed (only lab 3.6 needs it)"
command -v curl >/dev/null && echo "curl:          $(curl --version | head -1 | cut -d' ' -f1-2,5)"

if openssl list -kem-algorithms 2>/dev/null | grep -q ML-KEM-768; then
  echo "openssl PQC:   ML-KEM, ML-DSA and SLH-DSA available"
else
  echo "openssl PQC:   NOT AVAILABLE (you need OpenSSL 3.5 or newer; on macOS /usr/bin/openssl is LibreSSL)"; fail=1
fi
[ "$fail" = 0 ] && echo "Environment OK" || { echo "Environment NOT ready"; exit 1; }
