"""Print a TLS 1.3 handshake from a packet capture, one message at a time.

    python3 labs/s03/tls-handshake/read_handshake.py CAPTURE.pcap KEYLOG.txt

tshark does the decoding (and decrypts the encrypted part of the handshake with the key log).
This script only picks the fields that matter and prints them in order.
"""

from __future__ import annotations

import re
import subprocess
import sys
import xml.etree.ElementTree as ET

SERVER_PORT = "8443"


def short(showname: str) -> str:
    """'Cipher Suite: TLS_AES_256_GCM_SHA384 (0x1302)' -> 'TLS_AES_256_GCM_SHA384'"""
    value = showname.split(": ", 1)[-1]
    oid = re.fullmatch(r"[0-9.]+ \((.+)\)", value)  # '1.2.840.10045.2.1 (id-ecPublicKey)' -> 'id-ecPublicKey'
    if oid:
        return oid.group(1)
    return re.sub(r" \((0x)?[0-9a-f]+\)$", "", value)


def fields(elem, name):
    return [f for f in elem.iter("field") if f.get("name") == name]


def first(elem, name, default=""):
    found = fields(elem, name)
    return short(found[0].get("showname", "")) if found else default


def common_name(elem, part):
    """Common name of the subject or issuer of one certificate."""
    for f in elem.iter("field"):
        if f.get("name") == f"x509af.{part}":
            for g in f.iter("field"):
                m = re.search(r"id-at-commonName=([^,)]+)", g.get("showname", ""))
                if m:
                    return m.group(1)
    return "?"


def describe(msg) -> list[str]:
    kind = first(msg, "tls.handshake.type")
    lines = []
    if kind == "Client Hello":
        suites = [short(f.get("showname")) for f in fields(msg, "tls.handshake.ciphersuite")]
        tls13 = [s for s in suites if s.startswith("TLS_AES") or s.startswith("TLS_CHACHA")]
        lines.append(f"server name (SNI): {first(msg, 'tls.handshake.extensions_server_name')}")
        versions = [short(f.get('showname')) for f in fields(msg, 'tls.handshake.extensions.supported_version')]
        lines.append(f"versions offered: {', '.join(versions)}")
        lines.append(f"TLS 1.3 cipher suites offered: {', '.join(tls13)} (+{len(suites) - len(tls13)} for TLS 1.2)")
        groups = [short(f.get("showname")) for f in fields(msg, "tls.handshake.extensions_supported_group")]
        lines.append(f"key-exchange groups supported: {', '.join(groups)}")
        sigs = [short(f.get("showname")) for f in fields(msg, "tls.handshake.sig_hash_alg")]
        lines.append(f"signature algorithms accepted: {len(sigs)}, first: {', '.join(sigs[:4])}")
        shares = zip(fields(msg, "tls.handshake.extensions_key_share_group"),
                     fields(msg, "tls.handshake.extensions_key_share_key_exchange_length"))
        for group, length in shares:
            lines.append(f"key share: {short(group.get('showname'))}, {short(length.get('showname'))} bytes")
    elif kind == "Server Hello":
        lines.append(f"version chosen: {first(msg, 'tls.handshake.extensions.supported_version')}")
        lines.append(f"cipher suite chosen: {first(msg, 'tls.handshake.ciphersuite')}")
        lines.append(f"key share: {first(msg, 'tls.handshake.extensions_key_share_group')}, "
                     f"{first(msg, 'tls.handshake.extensions_key_share_key_exchange_length')} bytes")
    elif kind == "Certificate":
        for cert in fields(msg, "tls.handshake.certificate"):
            spki = fields(cert, "x509af.subjectPublicKeyInfo_element")
            key_alg = first(spki[0], "x509af.algorithm.id") if spki else "?"
            curve = first(spki[0], "pkcs1.namedCurve") if spki else ""
            sig_alg = first(cert, "x509af.algorithm.id")
            size = len(cert.get("value", "")) // 2
            lines.append(f"certificate: {common_name(cert, 'subject')}, issued by {common_name(cert, 'issuer')}")
            lines.append(f"  public key: {key_alg}{' ' + curve if curve else ''}; signed with {sig_alg}; {size} bytes")
    elif kind == "Certificate Verify":
        lines.append(f"signature algorithm: {first(msg, 'tls.handshake.sig_hash_alg')}")
        lines.append(f"signature: {first(msg, 'tls.handshake.client_cert_vrfy.sig_len')} bytes")
    elif kind == "Finished":
        lines.append("MAC over the whole handshake so far (verify data)")
    elif kind == "New Session Ticket":
        lines.append("a ticket the client may use to resume later")
    return lines


def main(pcap: str, keylog: str) -> None:
    pdml = subprocess.run(
        ["tshark", "-r", pcap, "-o", f"tls.keylog_file:{keylog}", "-Y", "tls.handshake", "-T", "pdml"],
        check=True, capture_output=True, text=True).stdout
    step = 0
    encrypted_note = False
    for packet in ET.fromstring(pdml).iter("packet"):
        sender = "client" if first(packet, "tcp.srcport") != SERVER_PORT else "server"
        receiver = "server" if sender == "client" else "client"
        for msg in fields(packet, "tls.handshake"):
            if not fields(msg, "tls.handshake.type"):
                continue
            kind = first(msg, "tls.handshake.type")
            if kind == "Encrypted Extensions" and not encrypted_note:
                print("    --- from here on, every handshake message is encrypted (handshake keys) ---")
                encrypted_note = True
            step += 1
            length = first(msg, "tls.handshake.length")
            print(f"{step:>2}. {sender} -> {receiver}  {kind}  ({length} bytes)")
            for line in describe(msg):
                print(f"      {line}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
