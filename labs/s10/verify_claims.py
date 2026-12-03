"""Lab 10.5: check a coding agent's list of cryptography, row by row, against the code and the scans.

    python3 labs/s10/verify_claims.py labs/s10/agent/answer.example.md

The answer is a Markdown table: | file:line | algorithm and key size | purpose | evidence | (labs/s10/agent/prompt.md).
For every row:
  CONFIRMED     the evidence text is on that line
  WRONG LINE    the evidence text is in the file, but on another line
  NOT FOUND     the file does not exist, or the evidence text is nowhere in it (an invented call)
  + "check": a number in the algorithm column (a key size) that is not on that line: confirm it yourself.
Then what the answer left out: Semgrep findings (state/scan/code.json, make lab-10.2) with no row near them (and which of
those are quantum-vulnerable),
configuration files with crypto settings, and dependencies with their own crypto library (state/scan/deps.json).
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("HARBOR_STATE", REPO / "state"))
NEAR = 2


def rows(answer: Path) -> list[dict]:
    out = []
    for line in answer.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and re.match(r"^[\w./-]+:\d+$", cells[0]):
            path, num = cells[0].rsplit(":", 1)
            out.append({"path": path, "line": int(num), "algorithm": cells[1], "purpose": cells[2],
                        "evidence": cells[3].strip("`").strip()})
    return out


def check(row: dict) -> tuple[str, str]:
    path = REPO / row["path"]
    if not path.is_file():
        return "NOT FOUND", "no such file"
    lines = path.read_text().splitlines()
    ev = row["evidence"]
    here = lines[row["line"] - 1].strip() if row["line"] <= len(lines) else ""
    if ev and ev in here:
        sizes = [n for n in re.findall(r"\d{3,4}", row["algorithm"]) if n not in here]
        note = f"; check: {', '.join(sizes)} is not on this line" if sizes else ""
        return "CONFIRMED", f"line {row['line']}: {here[:70]}{note}"
    hits = [i + 1 for i, l in enumerate(lines) if ev and ev in l.strip()]
    if hits:
        return "WRONG LINE", f"the evidence is on line {', '.join(map(str, hits))}, not {row['line']}"
    return "NOT FOUND", f"line {row['line']} is: {here[:60]!r}; the evidence is nowhere in the file"


def main(answer: Path) -> int:
    claims = rows(answer)
    print(f"== {len(claims)} rows in {answer.relative_to(REPO) if answer.is_relative_to(REPO) else answer}")
    for row in claims:
        status, detail = check(row)
        print(f"  {status:<10} {row['path']}:{row['line']}  {row['algorithm']}")
        print(f"             {detail}")

    print()
    print("== What the answer left out")
    code = STATE / "scan" / "code.json"
    if code.exists():
        findings = json.loads(code.read_text())["results"]
        missed = [f for f in findings if not any(c["path"] == f["path"] and abs(c["line"] - f["start"]["line"]) <= NEAR for c in claims)]
        print(f"  Semgrep findings with no row within {NEAR} lines: {len(missed)} of {len(findings)}")
        by_file: dict[str, list[str]] = {}
        for f in missed:
            by_file.setdefault(f["path"], []).append(str(f["start"]["line"]))
        for path, nums in by_file.items():
            print(f"    {path:<32} lines {', '.join(nums)}")
        vulnerable = [f for f in missed if "quantum-vulnerable" in f["extra"]["message"] and f["path"].endswith(".py")]
        print(f"  Of those, quantum-vulnerable code the answer never mentions: {len(vulnerable)}")
        for f in vulnerable:
            name = f["extra"]["message"].split(": ", 1)[0]
            loc = f'{f["path"]}:{f["start"]["line"]}'
            print(f"    {loc:<34} {name}")
        configs = sorted({f["path"] for f in findings if not f["path"].endswith(".py")})
        named = {c["path"] for c in claims}
        print(f"  Configuration files and scripts with crypto settings, not in the answer: "
              f"{', '.join(p for p in configs if p not in named) or 'none'}")
    else:
        print("  (run make lab-10.2 first for the Semgrep comparison)")
    deps = STATE / "scan" / "deps.json"
    if deps.exists():
        for pkg in json.loads(deps.read_text())["packages"]:
            libs = sorted({lib for b in pkg["binaries"] for lib in b["libraries"]})
            print(f"  Dependency with its own crypto library: {pkg['package']} {pkg['version']} ({', '.join(libs)})")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()))
