"""Live detection of handshakes without a post-quantum key exchange (NSA advisory PP-26-4956, action 6).

Reads proxy access-log lines in the lab's format (`port=… tls=… group=… "request" status client="…"`) and counts the
key-exchange group of every TLS connection. Any group that is not a post-quantum or hybrid group is reported.

    docker logs pq-s09-proxy 2>/dev/null | python3 labs/s09/proxy/pq_report.py
"""

from __future__ import annotations

import re
import sys
from collections import Counter

# Post-quantum and hybrid TLS groups (RFC 10024 hybrids, pure ML-KEM from draft-ietf-tls-mlkem), by name and by
# codepoint: some servers log the group as a hex codepoint when their OpenSSL has no short name for it.
PQ_GROUPS = {
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem512", "mlkem768", "mlkem1024",
    "0x11ec", "0x11eb", "0x11ed", "0x0200", "0x0201", "0x0202",
}

LINE = re.compile(r"port=(?P<port>\d+) tls=(?P<tls>\S*) group=(?P<group>\S*) ")


def is_pq(group: str) -> bool:
    return group.lower() in PQ_GROUPS


def report(lines) -> tuple[str, int]:
    """Return the report text and the number of handshakes without a post-quantum group."""
    counts: Counter = Counter()
    for line in lines:
        m = LINE.search(line)
        if m:
            counts[(m["port"], m["tls"], m["group"] or "-")] += 1
    out, weak = [], 0
    for (port, version, group), n in sorted(counts.items()):
        ok = is_pq(group)
        weak += 0 if ok else n
        out.append(f"  port {port}  {version:8} {group:16} {n:3}  {'post-quantum' if ok else 'NOT post-quantum'}")
    total = sum(counts.values())
    out.append(f"{weak} of {total} requests used a key exchange without a post-quantum group")
    return "\n".join(out), weak


def main() -> None:
    text, _ = report(sys.stdin)
    print(text)


if __name__ == "__main__":
    main()
