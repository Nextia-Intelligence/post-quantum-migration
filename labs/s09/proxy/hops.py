"""Lab 9.8: name the key-exchange group of each hop, from tshark's Server Hello fields ("srcport group")."""

import sys

GROUPS = {29: "X25519", 23: "secp256r1 (P-256)", 24: "secp384r1 (P-384)", 4587: "SecP256r1MLKEM768",
          4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024", 512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024"}
HOPS = {"8444": "client -> nginx     port 8444, the network      ", "8443": "nginx  -> API       port 8443, inside the pod   ",
        "9444": "client -> nginx     port 9444, the network, mTLS", "9443": "nginx  -> payments  port 9443, inside the pod   "}

seen: dict[str, list[int]] = {port: [] for port in HOPS}
for line in sys.stdin:
    parts = line.split()
    if len(parts) < 2 or parts[0] not in HOPS:
        continue
    code = int(parts[1].split(",")[0], 0)
    if code not in seen[parts[0]]:
        seen[parts[0]].append(code)
for port, codes in seen.items():          # in the order of HOPS: edge, API, mTLS listener, payments
    for code in codes:
        print(f"{HOPS[port]}: {GROUPS.get(code, hex(code))} (0x{code:04x})")
