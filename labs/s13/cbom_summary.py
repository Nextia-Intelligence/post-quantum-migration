"""The capstone's CBOM check: what is post-quantum now, and which watch-list entry keeps each thing that is not.

    python3 labs/s13/cbom_summary.py      (after make lab-10.2, lab-10.3 and lab-10.4; make capstone runs them)

Reads cbom/harbor-ledger.cdx.json (lab 10.4), the legacy entries in config/crypto-rules.toml and the `cbom` field of
each entry in labs/s12/backlog/factors.toml (the asset an entry keeps alive). Every quantum-vulnerable algorithm
(nistQuantumSecurityLevel 0) must belong to a legacy entry that is still there: exit code 1 if one does not.
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def level(c: dict):
    return c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("nistQuantumSecurityLevel")


def main() -> int:
    cbom = json.loads((REPO / "cbom/harbor-ledger.cdx.json").read_text())
    rules = {e["id"]: e for e in tomllib.loads((REPO / "config/crypto-rules.toml").read_text()).get("legacy", [])}
    factors = tomllib.loads((REPO / "labs/s12/backlog/factors.toml").read_text())["entry"]
    keeps = {}
    for i, f in factors.items():
        for name in [f["cbom"]] if isinstance(f.get("cbom"), str) else f.get("cbom", []):
            keeps[name.lower()] = i
    algs = [c for c in cbom["components"] if c["bom-ref"].startswith("crypto/algorithm/")]
    pq = sorted(f"{c['name']} ({level(c)})" for c in algs if (level(c) or 0) >= 1)
    old = sorted(c["name"] for c in algs if level(c) == 0)
    print(f"CBOM {cbom['metadata']['component']['name']} {cbom['metadata']['component']['version']}: "
          f"{len(algs)} algorithms, {len(pq)} post-quantum, {len(old)} quantum-vulnerable")
    print("Post-quantum now (NIST security category):")
    print(f"  {', '.join(pq)}")
    print("Quantum-vulnerable, and the watch-list entry that keeps each one:")
    missing = 0
    for name in old:
        entry = keeps.get(name.lower())
        if entry in rules:
            e = rules[entry]
            print(f"  {name:<20} {entry:<22} review {e.get('review', '(none)')}, expires {e['expires']}")
        else:
            missing += 1
            print(f"  {name:<20} FAIL: no legacy entry keeps it: remove it, or document it in config/crypto-rules.toml")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
