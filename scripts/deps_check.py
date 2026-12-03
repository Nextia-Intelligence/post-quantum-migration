"""Check the libraries and tools Harbor Ledger depends on (section 12.2): version and post-quantum capabilities.

    python3 scripts/deps_check.py [--deps FILE] [--record FILE]

For every dependency in config/crypto-deps.toml: find it, read its version, compare it with `min`, then try each
capability in `needs` (a real call: list an algorithm, set a TLS group, make a key, ask ssh). Prints one line per
dependency, writes the result as JSON (default state/deps.json) and exits with 1 if anything is missing, too old or
lacks a capability. Standard library only for the checks themselves, so it runs on any image with Python 3.11+.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import re
import shutil
import ssl
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def run(*cmd: str) -> str:
    out = subprocess.run(list(cmd), capture_output=True, text=True)
    return out.stdout + out.stderr


def numbers(version: str) -> tuple[int, ...]:
    """'3.5.10' -> (3, 5, 10); '10.6p2' -> (10, 6, 2)."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


# ------------------------------------------------------------------ versions: (version, extra note) or (None, why not)

def version_of(name: str) -> tuple[str | None, str]:
    if name == "openssl":
        if not shutil.which("openssl"):
            return None, "not installed"
        text = run("openssl", "version")
        m = re.match(r"OpenSSL (\d+\.\d+\.\d+)", text)
        return (m[1], "") if m else (None, f"not OpenSSL: {text.split()[0] if text else '?'}")
    if name == "python-ssl":
        m = re.match(r"OpenSSL (\d+\.\d+\.\d+)", ssl.OPENSSL_VERSION)
        return (m[1], "") if m else (None, f"not OpenSSL: {ssl.OPENSSL_VERSION}")
    if name == "cryptography":
        try:
            version = importlib.metadata.version("cryptography")
        except importlib.metadata.PackageNotFoundError:
            return None, "not installed"
        try:
            from cryptography.hazmat.backends.openssl.backend import backend
            return version, f"its own {backend.openssl_version_text().split(' ')[0]} {backend.openssl_version_text().split(' ')[1]}"
        except Exception:  # noqa: BLE001
            return version, ""
    if name == "openssh":
        if not shutil.which("ssh"):
            return None, "not installed"
        m = re.match(r"OpenSSH_(\d+\.\d+(?:p\d+)?)", run("ssh", "-V"))
        return (m[1], "") if m else (None, "not OpenSSH")
    return None, "no version check for this name"


# ------------------------------------------------------------------ capabilities: None if fine, else what failed

def try_capability(need: str) -> str | None:
    kind, _, what = need.partition(": ")
    try:
        if kind == "openssl list":
            if not shutil.which("openssl"):
                return "no openssl command"
            listing = run("openssl", "list", "-kem-algorithms") + run("openssl", "list", "-signature-algorithms")
            return None if what in listing else f"{what} not in openssl list"
        if kind == "tls group":
            ctx = ssl.create_default_context()
            if hasattr(ctx, "set_groups"):  # Python 3.15+
                ctx.set_groups(what)
                return None
            sys.path.insert(0, str(REPO / "src"))
            try:
                from harbor_ledger.tls import set_groups  # the same OpenSSL call, for Python before 3.15
            except ImportError as exc:
                return f"{what}: not tried (Harbor Ledger's code needs {exc.name} to load)"
            set_groups(ctx, what)
            return None
        if kind == "key":
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
            {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey}[what].generate()
            return None
        if kind in ("ssh kex", "ssh key"):
            if not shutil.which("ssh"):
                return "no ssh command"
            return None if what in run("ssh", "-Q", kind.split()[1]).split() else f"ssh -Q {kind.split()[1]}: no {what}"
    except Exception as exc:  # noqa: BLE001  (an import error or a refused group is the answer)
        return f"{what}: {type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}".rstrip(": ")
    return f"unknown capability {need!r}"


def check(dep: dict) -> dict:
    version, note = version_of(dep["name"])
    problems = []
    if version is None:
        problems.append(note)
    elif numbers(version) < numbers(dep["min"]):
        problems.append(f"too old: {dep['min']} or newer needed")
    for need in dep.get("needs", []) if version else []:  # nothing to try on something that is not there
        if (problem := try_capability(need)) is not None:
            problems.append(problem)
    return {"name": dep["name"], "version": version, "min": dep["min"], "note": note if version else "",
            "needs": dep.get("needs", []), "problems": problems, "why": dep["why"], "source": dep.get("source", "")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--deps", type=Path, default=REPO / "config/crypto-deps.toml")
    ap.add_argument("--record", type=Path, default=REPO / "state/deps.json")
    args = ap.parse_args(argv)
    deps = tomllib.loads(args.deps.read_text())["dependency"]
    print(f"dependency check: {args.deps.relative_to(REPO) if args.deps.is_relative_to(REPO) else args.deps}")
    results = [check(d) for d in deps]
    failures = 0
    for r in results:
        status = "FAIL" if r["problems"] else "ok"
        failures += bool(r["problems"])
        caps = ", ".join(n.partition(": ")[2] for n in r["needs"])
        print(f"  {status:<5} {r['name']:<13} {r['version'] or '-':<8} min {r['min']:<7} {caps}"
              + (f" ({r['note']})" if r["note"] else ""))
        for p in r["problems"]:
            print(f"        {p}")
            if p.startswith("too old"):
                print(f"        why: {r['why']}")
    args.record.parent.mkdir(parents=True, exist_ok=True)
    args.record.write_text(json.dumps(results, indent=2) + "\n")
    rel = args.record.relative_to(REPO) if args.record.is_relative_to(REPO) else args.record
    if failures:
        print(f"== FAIL: {failures} of {len(results)} dependencies (recorded in {rel})")
        return 1
    print(f"== PASS: {len(results)} dependencies (recorded in {rel})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
