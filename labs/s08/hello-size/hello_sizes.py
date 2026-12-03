"""Client Hello sizes in a capture: one row per connection.

    python3 labs/s08/hello-size/hello_sizes.py CAPTURE.pcap

For each Client Hello (a HelloRetryRequest leads to a second one on the same connection), prints the key shares it
carries, the size of the Client Hello message and of its TLS record (5-byte header included), and how many TCP
segments that record needs on a path with a 1500-byte MTU: the maximum segment size there is 1460 bytes
(1500 - 20 IPv4 header - 20 TCP header), so it is ceil(record / 1460), before TCP options.

Why not count segments in the capture? On loopback the MTU is 65536, and Linux hands tcpdump one large packet even
when the socket's segment size is smaller (segmentation offload), so a loopback capture cannot show the split.
"""

from __future__ import annotations

import math
import subprocess
import sys

NAMES = {"29": "x25519", "23": "secp256r1", "24": "secp384r1", "4588": "X25519MLKEM768",
         "4587": "SecP256r1MLKEM768", "4589": "SecP384r1MLKEM1024", "514": "MLKEM1024"}

MSS = 1460

FIELDS = ["tcp.stream", "tls.handshake.length", "tls.record.length", "tls.handshake.extensions_key_share_group",
          "tls.handshake.extensions_key_share_key_exchange_length"]


def rows(pcap: str):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y", "tls.handshake.type == 1", "-T", "fields", "-E", "separator=;",
         "-E", "occurrence=a", "-E", "aggregator=,"] + sum((["-e", f] for f in FIELDS), []),
        check=True, capture_output=True, text=True).stdout
    seen = set()
    for line in out.splitlines():
        stream, hs_len, rec_lens, groups, lengths = line.split(";")
        first = stream not in seen
        seen.add(stream)
        shares = " + ".join(f"{NAMES.get(g, g)} ({n})" for g, n in zip(groups.split(","), lengths.split(",")) if g)
        record = int(rec_lens.split(",")[-1]) + 5  # the handshake record; after an HRR a 1-byte CCS record comes first
        yield first, int(hs_len.split(",")[0]), record, math.ceil(record / MSS), shares


def main(pcap: str) -> None:
    print(f"  {'key shares in the Client Hello (bytes)':<38} {'Client Hello':>12} {'TLS record':>11} {'segments at MTU 1500':>21}")
    for first, hs_len, rec_len, segments, shares in rows(pcap):
        note = "" if first else "   (after a HelloRetryRequest)"
        print(f"  {shares:<38} {hs_len:>12} {rec_len:>11} {segments:>21}{note}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
