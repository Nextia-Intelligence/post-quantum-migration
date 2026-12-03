"""Lab 8.6: run a test server with the TLS profile in cnsa2.cnf, then check what it accepts and refuses.

    python3 labs/s08/cnsa/validate.py [PROFILE.cnf]

Action 2 of NSA's advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956) ends with "Validating the
resulting server configuration and documenting the change". This script is the validation: every check is one
`openssl s_client` connection that must succeed or fail. The result is also written to state/s08/cnsa/validation.txt,
which goes into the change record (CHANGE.md).

The test server is `openssl s_server`, loaded with the profile through OPENSSL_CONF. Its certificate is ECDSA P-384,
signed with SHA-384, from a test CA the script creates in state/s08/cnsa/.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PROFILE = REPO / "labs/s08/cnsa/cnsa2.cnf"
STATE = Path(os.environ.get("HARBOR_STATE", REPO / "state")) / "s08/cnsa"
HOST = "api.harborledger.example"
PORT = 8446

# (what the client offers, extra s_client options, should the server accept it?)
CHECKS = [
    ("TLS 1.3, ML-KEM-1024 (MLKEM1024)", ["-groups", "MLKEM1024"], True),
    ("TLS 1.3, hybrid SecP384r1MLKEM1024", ["-groups", "SecP384r1MLKEM1024"], True),
    ("OpenSSL 3.5 defaults (X25519MLKEM768, X25519, ...)", [], False),
    ("TLS 1.3, X25519MLKEM768 (the web profile)", ["-groups", "X25519MLKEM768"], False),
    ("TLS 1.3, ML-KEM-768 (MLKEM768)", ["-groups", "MLKEM768"], False),
    ("TLS 1.3, X25519", ["-groups", "X25519"], False),
    ("TLS 1.3, P-256", ["-groups", "P-256"], False),
    ("TLS 1.3, P-384 alone", ["-groups", "P-384"], False),
    ("TLS 1.2", ["-tls1_2"], False),
    # MLKEM1024 for a CNSA profile, X25519 for a web profile: only the cipher suite can make these two fail.
    ("TLS 1.3, AES-128-GCM suite only", ["-groups", "MLKEM1024:X25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], False),
    ("TLS 1.3, ChaCha20-Poly1305 suite only", ["-groups", "MLKEM1024:X25519", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"], False),
]


def run(*cmd, env=None, input_=None):
    return subprocess.run(list(cmd), capture_output=True, text=True, env=env, input=input_)


def make_certificate() -> tuple[Path, Path, Path]:
    """A test CA and a server certificate, both ECDSA P-384 with SHA-384."""
    STATE.mkdir(parents=True, exist_ok=True)
    ca_key, ca_crt = STATE / "ca-p384.key", STATE / "ca-p384.crt"
    key, csr, crt = STATE / "server-p384.key", STATE / "server-p384.csr", STATE / "server-p384.crt"
    if crt.exists():
        return ca_crt, crt, key
    ext = STATE / "server.ext"
    ext.write_text(f"subjectAltName = DNS:{HOST}\nextendedKeyUsage = serverAuth\n")
    for k in (ca_key, key):
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", str(k))
    run("openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha384", "-days", "30", "-out", str(ca_crt),
        "-subj", "/O=Harbor Ledger (test)/CN=Harbor Ledger CNSA Test CA")
    run("openssl", "req", "-new", "-key", str(key), "-subj", f"/O=Harbor Ledger (test)/CN={HOST}", "-out", str(csr))
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-sha384",
        "-days", "30", "-extfile", str(ext), "-out", str(crt))
    return ca_crt, crt, key


def profile_lines(profile: Path) -> list[str]:
    lines, inside = [], False
    for line in profile.read_text().splitlines():
        if line.startswith("["):
            inside = line.strip() == "[tls_profile]"
        elif inside and line.strip() and not line.lstrip().startswith("#"):
            lines.append(line.strip())
    return lines


def start_server(profile: Path, crt: Path, key: Path) -> subprocess.Popen:
    env = {**os.environ, "OPENSSL_CONF": str(profile)}
    server = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{PORT}", "-cert", str(crt), "-key", str(key),
                               "-www", "-quiet"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
            return server
        except OSError:
            if server.poll() is not None:
                sys.exit(f"the test server did not start:\n{server.stderr.read()}")
            time.sleep(0.1)
    sys.exit("the test server did not start")


def probe(ca: Path, options: list[str]) -> tuple[bool, str]:
    """One connection. Returns (accepted, what was negotiated or why it failed)."""
    env = {k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}  # the client keeps OpenSSL's defaults
    out = run("openssl", "s_client", "-connect", f"127.0.0.1:{PORT}", "-servername", HOST, "-CAfile", str(ca),
              "-brief", *options, env=env, input_="")
    out = out.stdout + out.stderr
    proto = re.search(r"Protocol version: (\S+)", out)
    if proto and "Verification: OK" in out:
        suite = re.search(r"Ciphersuite: (\S+)", out).group(1)
        group = re.search(r"Negotiated TLS1.3 group: (\S+)|Peer Temp Key: (.+?)(?:, \d+ bits|$)", out, re.M)
        sig = re.search(r"Signature type: (\S+)", out)
        return True, " ".join(x for x in (proto.group(1), suite, group and (group.group(1) or group.group(2)),
                                          sig and sig.group(1)) if x)
    alert = re.search(r"alert ([a-z ]+?)(?::|$)", out, re.M) or re.search(r"error:[0-9A-F]+:SSL routines:\w+:([^:]+)", out)
    return False, f"refused: {alert.group(1).strip() if alert else 'no connection'}"


def main(profile: Path) -> int:
    ca, crt, key = make_certificate()
    print(f"== The profile under test: {profile.relative_to(REPO) if profile.is_relative_to(REPO) else profile}")
    for line in profile_lines(profile):
        print(f"  {line}")
    print()
    print(f"== Test server: openssl s_server on port {PORT}, certificate ECDSA P-384 signed with SHA-384")
    server = start_server(profile, crt, key)
    report = []
    try:
        print()
        print("== Checks (one openssl s_client connection each)")
        header = f"  {'#':>2}  {'client offers':<52} {'expect':<7} {'got':<7} result"
        print(header)
        report.append(header)
        passed = 0
        for i, (label, options, expect) in enumerate(CHECKS, 1):
            accepted, detail = probe(ca, options)
            ok = accepted == expect
            passed += ok
            line = (f"  {i:>2}  {label:<52} {'accept' if expect else 'refuse':<7} {'accept' if accepted else 'refuse':<7} "
                    f"{'PASS' if ok else 'FAIL'}  {detail}")
            print(line)
            report.append(line)
    finally:
        server.terminate()
        server.wait()
    summary = f"{passed} of {len(CHECKS)} checks pass"
    print()
    print(f"Result: {summary}.")
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / "validation.txt").write_text("\n".join([f"Profile: {profile.name}", *profile_lines(profile), "", *report,
                                                     "", f"Result: {summary}.", ""]))
    print(f"Written to {(STATE / 'validation.txt').relative_to(REPO) if (STATE / 'validation.txt').is_relative_to(REPO) else STATE / 'validation.txt'}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else PROFILE))
