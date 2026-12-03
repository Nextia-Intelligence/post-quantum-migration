"""Lab 12.1: turn the legacy entries into an ordered backlog.

    python3 labs/s12/backlog/backlog.py [RULES]      (default: config/crypto-rules.toml)

Reads the legacy entries (what is left, with owner and expiry) from config/crypto-rules.toml and the three factors
for each one from labs/s12/backlog/factors.toml. Scores each entry: lifetime + exposure + (3 - effort). Entries that
we can do now go in the backlog, highest score first (then the earliest expiry); blocked entries go on a watch list.
Fails if a legacy entry has no factors, or factors name an entry that does not exist: every exception needs a place
in the plan.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def score(f: dict) -> int:
    return f["lifetime"] + f["exposure"] + (3 - f["effort"])


def main(rules_path: Path | None = None) -> int:
    rules = tomllib.loads((rules_path or REPO / "config/crypto-rules.toml").read_text())
    factors = tomllib.loads((Path(__file__).parent / "factors.toml").read_text())
    legacy = {e["id"]: e for e in rules.get("legacy", [])}
    entries = factors["entry"]
    missing, unknown = sorted(set(legacy) - set(entries)), sorted(set(entries) - set(legacy))

    print(f"== Done ({factors.get('done_in', 'sections 6 to 9')})")
    for line in factors["done"]:
        print(f"  ok  {line}")

    rows = sorted(((score(f), legacy[i]["expires"], i, f) for i, f in entries.items() if i in legacy),
                  key=lambda r: (-r[0], r[1], r[2]))
    now = [r for r in rows if r[3]["effort"] < 3]
    watch = [r for r in rows if r[3]["effort"] >= 3]
    head = f"  {'#':<2} {'legacy entry':<22} {'protects':<8} {'life':>4} {'exp':>4} {'effort':>6} {'score':>6}   {'owner':<14} expires"

    print()
    print(f"== Left: {len(legacy)} legacy entries in config/crypto-rules.toml; score = lifetime + exposure + (3 - effort)")
    print("Backlog: we can do these now")
    print(head if now else "  (empty: everything we can do ourselves is done)")
    for n, (s, expires, i, f) in enumerate(now, 1):
        print(f"  {n:<2} {i:<22} {f['protects']:<8} {f['lifetime']:>4} {f['exposure']:>4} {f['effort']:>6} {s:>6}   "
              f"{legacy[i]['owner']:<14} {expires}")
        print(f"     next: {f['next']}")
    print("Watch list: blocked by others")
    print(head)
    for n, (s, expires, i, f) in enumerate(watch, 1):
        print(f"  {n:<2} {i:<22} {f['protects']:<8} {f['lifetime']:>4} {f['exposure']:>4} {f['effort']:>6} {s:>6}   "
              f"{legacy[i]['owner']:<14} {expires}")
        print(f"     waits for: {f['blocked_by']}")
        print(f"     meanwhile: {f['next']}")

    for i in missing:
        print(f"FAIL legacy entry {i} has no factors in labs/s12/backlog/factors.toml: where does it go in the plan?")
    for i in unknown:
        print(f"FAIL factors for {i}, which is not a legacy entry in config/crypto-rules.toml")
    return 1 if missing or unknown else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else None))
