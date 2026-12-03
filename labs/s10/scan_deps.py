"""Lab 10.2, part 2: the cryptography inside your dependencies.

Your code calls pyca/cryptography and Python's ssl module, but the algorithms run in compiled libraries that came
with them. This script looks for those libraries:

1. Every installed Python package with compiled files (.so) that contain a TLS or crypto library's version string.
2. The OpenSSL behind Python's ssl module, and the openssl and ssh programs on the PATH.

It reads files and asks the libraries for their versions; it changes nothing. Output: the table below and
state/scan/deps.json.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import sys
from importlib import metadata
from pathlib import Path

# Version strings that crypto libraries compile into their binaries.
SIGNATURES = [
    ("OpenSSL", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:[ -][A-Za-z0-9.]+)? +\d+ [A-Z][a-z]{2} \d{4}")),
    ("BoringSSL", re.compile(rb"BoringSSL")),
    ("AWS-LC", re.compile(rb"AWS-LC (\d+\.\d+\.\d+)")),
    ("LibreSSL", re.compile(rb"LibreSSL (\d+\.\d+\.\d+)")),
    ("libsodium", re.compile(rb"libsodium")),
]


def native_crypto(path: Path) -> list[str]:
    data = path.read_bytes()
    found = []
    for name, rx in SIGNATURES:
        m = rx.search(data)
        if m:
            found.append(f"{name} {m.group(1).decode()}" if m.groups() else name)
    return found


def packages() -> list[dict]:
    rows = []
    for dist in sorted(metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        hits = []
        for f in dist.files or []:
            if f.suffix == ".so" or ".so." in f.name:
                p = Path(dist.locate_file(f))
                if p.is_file():
                    libs = native_crypto(p)
                    if libs:
                        hits.append({"file": str(f), "libraries": libs})
        if hits:
            rows.append({"package": dist.metadata["Name"], "version": dist.version, "binaries": hits})
    return rows


def run(cmd: list[str]) -> str:
    if not shutil.which(cmd[0]):
        return "not installed"
    out = subprocess.run(cmd, capture_output=True, text=True)
    return (out.stdout or out.stderr).strip().splitlines()[0]


def main() -> int:
    pkgs = packages()
    system = {
        "python ssl module": ssl.OPENSSL_VERSION,
        "openssl (CLI)": run(["openssl", "version"]),
        "ssh (client)": run(["ssh", "-V"]),
    }
    print(f"== Python packages with a crypto library compiled in ({sys.prefix})")
    for row in pkgs:
        for b in row["binaries"]:
            print(f"  {row['package']} {row['version']:<9} {', '.join(b['libraries']):<16} {b['file']}")
    if not pkgs:
        print("  none found")
    print()
    print("== Crypto libraries the system provides")
    for k, v in system.items():
        print(f"  {k:<18} {v}")

    out = Path(os.environ.get("HARBOR_STATE", "state")) / "scan" / "deps.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"python": sys.version.split()[0], "packages": pkgs, "system": system}, indent=2) + "\n")
    print()
    print(f"Saved: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
