"""Lab 10.2, part 1: find the cryptography in Harbor Ledger's code and configuration.

Two methods, side by side:
1. The CRYPTO: markers (grep). Fast, but only as good as the people who wrote them.
2. Semgrep with the rules in labs/s10/rules/ (crypto.yml, and your own in my-rules.yml). It reads the code
   itself, so it also finds uses nobody marked. It only finds what a rule describes.

Then it compares them: markers with no finding near them (the rules don't reach), and findings with no marker
near them (nobody marked them). Output: the tables below and state/scan/code.json (Semgrep's JSON).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# config/ holds the crypto policy from section 11 on; it does not exist before that.
TARGETS = [t for t in ("src", "ssh", "scripts", "config") if (REPO / t).exists()]
NEAR = 2  # lines: a marker "covers" a finding on the same line or up to two lines below it


def markers() -> list[tuple[str, int, str]]:
    out = []
    for target in TARGETS:
        for path in sorted((REPO / target).rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            for n, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
                m = re.search(r"#\s*CRYPTO:\s*(.*)", line)
                if m and "`" not in line:  # skip the docstring that explains the markers
                    out.append((str(path.relative_to(REPO)), n, m.group(1).strip()))
    return out


def semgrep(out: Path) -> list[dict]:
    rules = [str(p) for p in sorted((REPO / "labs/s10/rules").glob("*.yml"))]
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--quiet", "--json", "--output", str(out)]
    for r in rules:
        cmd += ["--config", r]
    proc = subprocess.run(cmd + TARGETS, cwd=REPO, capture_output=True, text=True)
    if proc.returncode not in (0, 1) or not out.exists():
        sys.exit(f"semgrep failed:\n{proc.stderr}")
    data = json.loads(out.read_text())
    for err in data.get("errors", []):
        print(f"semgrep: {err.get('type')}: {err.get('message') or err.get('long_msg')}", file=sys.stderr)
    return data["results"]


def name_of(result: dict) -> str:
    return result["extra"]["message"].split(": ", 1)[0].strip()


def main() -> int:
    state = Path(os.environ.get("HARBOR_STATE", REPO / "state"))
    out = state / "scan" / "code.json"
    out.parent.mkdir(parents=True, exist_ok=True)

    marks = markers()
    print(f'== 1. Markers: grep -rn "CRYPTO:" {" ".join(TARGETS)}  ({len(marks)} lines)')
    for path, line, text in marks:
        print(f"  {path}:{line}  {text}")

    results = semgrep(out)
    files = sorted({r["path"] for r in results})
    print()
    print(f"== 2. Semgrep, rules in labs/s10/rules/  ({len(results)} findings in {len(files)} files)")
    for r in sorted(results, key=lambda r: (r["path"], r["start"]["line"])):
        loc = f'{r["path"]}:{r["start"]["line"]}'
        print(f"  {loc:<34} {name_of(r):<34} {r['check_id'].rsplit('.', 1)[-1]}")

    def covered(path: str, line: int) -> bool:
        return any(p == path and 0 <= line - m <= NEAR for p, m, _ in marks)

    def found(path: str, line: int) -> bool:
        return any(r["path"] == path and 0 <= r["start"]["line"] - line <= NEAR for r in results)

    unmarked = [r for r in results if not covered(r["path"], r["start"]["line"])]
    unfound = [m for m in marks if not found(m[0], m[1])]
    print()
    print(f"== 3. Compare (a marker covers its own line and the {NEAR} lines below it)")
    print(f"  Found by Semgrep, no marker nearby: {len(unmarked)}")
    for r in unmarked:
        print(f'    {r["path"]}:{r["start"]["line"]}  {name_of(r)}')
    print(f"  Marker with no Semgrep finding nearby: {len(unfound)}")
    for path, line, text in unfound:
        print(f"    {path}:{line}  {text}")
    print()
    print(f"Saved: {out.relative_to(REPO) if out.is_relative_to(REPO) else out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
