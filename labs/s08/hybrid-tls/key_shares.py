"""Print the key shares of a captured TLS 1.3 handshake and what each one is made of.

    python3 labs/s08/hybrid-tls/key_shares.py CAPTURE.pcap
"""

from __future__ import annotations

import subprocess
import sys

# Sizes from RFC 10024 (sections 4.1 and 4.2) and RFC 8446 / RFC 7748 for X25519.
PARTS = {
    ("x25519", "client"): "X25519 public value",
    ("x25519", "server"): "X25519 public value",
    ("X25519MLKEM768", "client"): "1184 ML-KEM-768 encapsulation key + 32 X25519",
    ("X25519MLKEM768", "server"): "1088 ML-KEM-768 ciphertext + 32 X25519",
    ("SecP384r1MLKEM1024", "client"): "97 P-384 + 1568 ML-KEM-1024 encapsulation key",
    ("SecP384r1MLKEM1024", "server"): "97 P-384 + 1568 ML-KEM-1024 ciphertext",
    ("MLKEM1024", "client"): "ML-KEM-1024 encapsulation key",
    ("MLKEM1024", "server"): "ML-KEM-1024 ciphertext",
}


def shares(pcap: str):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y", "tls.handshake.type == 1 || tls.handshake.type == 2", "-T", "fields",
         "-E", "separator=;", "-e", "tls.handshake.type", "-e", "tls.handshake.extensions_key_share_group",
         "-e", "tls.handshake.extensions_key_share_key_exchange_length"],
        check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        kind, groups, lengths = line.split(";")
        sender = "client" if kind.split(",")[0] == "1" else "server"
        for group, length in zip(groups.split(","), lengths.split(",")):
            yield sender, group, int(length)



def main(pcap: str) -> None:
    rows = [("lab 3.6", "client", "x25519", 32), ("lab 3.6", "server", "x25519", 32)]
    rows += [("this capture", s, g, n) for s, g, n in shares(pcap)]
    for where, sender, group, length in rows:
        group = GROUP_NAMES.get(group, group)
        print(f"  {where:<13} {sender:<7} {group:<19} {length:>5} bytes   {PARTS.get((group, sender), '')}")


GROUP_NAMES = {"29": "x25519", "4588": "X25519MLKEM768", "4589": "SecP384r1MLKEM1024", "514": "MLKEM1024",
               "0x001d": "x25519", "0x11ec": "X25519MLKEM768", "0x11ed": "SecP384r1MLKEM1024", "0x0202": "MLKEM1024"}

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
