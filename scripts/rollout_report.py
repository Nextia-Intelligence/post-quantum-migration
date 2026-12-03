"""Measure a rollout from the API's log (section 12.3): connections, handshake failures and key-exchange groups,
for the canary and for the rest (stable).

    python3 scripts/rollout_report.py < server.log

Reads `harbor serve` log lines. While a rollout flag is on, every line of a connection ends with rollout=canary or
rollout=stable; lines without a tag (no flag on) count as stable. A successful connection is a request line with its
TLS details, a failed one is a "handshake failed" line. Exit code 0; the verdict is printed, not enforced.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from dataclasses import dataclass, field

OK = re.compile(r"^\[api\] \S+ \S+ -> \d+ \(TLSv[\d.]+ \S+ (?P<group>\S+)\)(?: rollout=(?P<variant>\w+))?$")
FAILED = re.compile(r"^\[api\] handshake failed from \S+ (?P<error>.*?)(?: rollout=(?P<variant>\w+))?$")
REASON = re.compile(r"\[SSL: (?P<reason>[A-Z_]+)\]|(?P<other>EOF|timed out|reset)")


@dataclass
class Counts:
    connections: int = 0
    failed: int = 0
    groups: Counter = field(default_factory=Counter)
    errors: Counter = field(default_factory=Counter)

    @property
    def failure_rate(self) -> float:
        """Failed connections in percent (0.0 when there were none)."""
        return 100.0 * self.failed / self.connections if self.connections else 0.0


def count(lines) -> dict[str, Counts]:
    variants = {"stable": Counts(), "canary": Counts()}
    for line in lines:
        line = line.rstrip("\n")
        if m := OK.match(line):
            c = variants[m["variant"] or "stable"]
            c.connections += 1
            c.groups[m["group"]] += 1
        elif m := FAILED.match(line):
            c = variants[m["variant"] or "stable"]
            c.connections += 1
            c.failed += 1
            r = REASON.search(m["error"])
            c.errors[(r["reason"] or r["other"]) if r else m["error"][:40]] += 1
    return variants


def verdict(stable: Counts, canary: Counts, min_connections: int = 10) -> str | None:
    """Exercise 12, part B: decide what to do with the flag. Return "wait", "roll back" or "ramp up":

    - "wait": the canary has had fewer than min_connections connections, too few to judge.
    - "roll back": the canary's failure rate is more than 1 percentage point above the stable failure rate.
    - "ramp up": otherwise.
    """
    if canary.connections < min_connections:
        return "wait"
    if canary.failure_rate > stable.failure_rate + 1.0:
        return "roll back"
    return "ramp up"


def report(lines) -> str:
    v = count(lines)
    out = [f"  {'variant':<8} {'connections':>11} {'failed':>7} {'rate':>7}   key-exchange groups"]
    for name, c in v.items():
        groups = ", ".join(f"{g} {n}" for g, n in c.groups.most_common()) or "-"
        out.append(f"  {name:<8} {c.connections:>11} {c.failed:>7} {c.failure_rate:>6.1f}%   {groups}")
    for name, c in v.items():
        for error, n in c.errors.most_common():
            out.append(f"  {name} handshake failures: {n} x {error}")
    decision = verdict(v["stable"], v["canary"]) if v["canary"].connections else None
    if decision:
        out.append(f"  verdict: {decision}")
    return "\n".join(out)


if __name__ == "__main__":
    print(report(sys.stdin))
