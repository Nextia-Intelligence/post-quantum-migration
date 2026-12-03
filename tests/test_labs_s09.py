"""The section 9 labs: the parts that run inside the lab image (make lab-9.8 and lab-9.6 need Docker on the host)."""

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

from conftest import needs_pqc_openssl

REPO = Path(__file__).resolve().parents[1]
S09 = REPO / "labs/s09"


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(*cmd):
    out = subprocess.run(list(cmd), cwd=REPO, capture_output=True, text=True, env=os.environ.copy(), timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout + out.stderr


@needs_pqc_openssl
def test_lab_9_3_python():
    out = run(sys.executable, "labs/s09/languages/python_pq.py")
    assert re.search(r"create_default_context\(\)\s+-> Negotiated TLS1.3 group: X25519MLKEM768", out)
    assert re.search(r'set_ecdh_curve\("X25519"\)\s+-> Peer Temp Key: X25519', out)
    assert "ValueError: unknown elliptic curve name 'X25519MLKEM768'" in out
    assert "ciphertext 1088 bytes" in out and "signature 3309 bytes" in out
    assert "slhdsa module: no" in out


@needs_pqc_openssl
def test_legacy_backend_is_pinned_to_x25519():
    legacy = load(S09 / "proxy/legacy_backend.py")
    api, payments = legacy.start(0, 0)
    try:
        port = api.server_address[1]
        out = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}"], input="", capture_output=True,
                             text=True, timeout=10).stdout
        assert "Peer Temp Key: X25519" in out          # OpenSSL 3.5 offers the hybrid group; the backend picks X25519
        assert "X25519MLKEM768" not in out
    finally:
        api.shutdown()
        payments.shutdown()


def test_pq_report_counts_handshakes_without_a_pq_group():
    report = load(S09 / "proxy/pq_report.py").report
    lines = [
        'port=8444 tls=TLSv1.3 group=0x11ec "GET /health HTTP/1.1" 200 client=""',
        'port=8444 tls=TLSv1.3 group=X25519MLKEM768 "GET /health HTTP/1.1" 200 client=""',
        'port=8444 tls=TLSv1.3 group=x25519 "GET /health HTTP/1.1" 200 client=""',
        'port=9444 tls=TLSv1.3 group=prime256v1 "GET /payments/INV-2041 HTTP/1.1" 200 client="CN=harbor-api"',
        "not a log line",
    ]
    text, weak = report(lines)
    assert weak == 2
    assert "2 of 4 requests used a key exchange without a post-quantum group" in text


def test_hops_names_the_groups():
    out = subprocess.run([sys.executable, str(S09 / "proxy/hops.py")], input="8443 29\n8444 4588\n8443 29\n9999 1\n",
                         capture_output=True, text=True).stdout
    assert out.splitlines() == ["client -> nginx     port 8444, the network      : X25519MLKEM768 (0x11ec)",
                                "nginx  -> API       port 8443, inside the pod   : X25519 (0x001d)"]


def test_nginx_conf_uses_only_files_from_the_test_pki(lab_keys):
    conf = (S09 / "proxy/nginx.conf").read_text()
    assert conf.count("{") == conf.count("}")
    names = {p.name for p in lab_keys.pki.iterdir()}
    for path in re.findall(r"/lab/state/pki/(\S+?);", conf):
        assert path in names, path
    assert re.search(r"listen 8444 ssl;", conf) and re.search(r"listen 9444 ssl;", conf)


def test_run_scripts_pin_images_by_digest():
    for script in (S09 / "proxy/run.sh", S09 / "images/check_images.sh"):
        for image in re.findall(r"(?:nginx|python):[\w.-]+(@sha256:\w+)?", script.read_text()):
            assert image.startswith("@sha256:") and len(image) == 8 + 64, script
