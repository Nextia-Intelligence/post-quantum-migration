"""Checks for exercise 9. Run: make check-s09"""

import re
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CONF = REPO / "labs/s09/proxy/nginx.conf"
PQ_FIRST = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}


def servers() -> dict[str, str]:
    """The text of each `server { … }` block in nginx.conf, by its listen port (comments removed)."""
    text = "\n".join(line.split("#", 1)[0] for line in CONF.read_text().splitlines())
    blocks, i = {}, 0
    while (m := re.compile(r"\bserver\s*\{").search(text, i)):
        depth, j = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        block = text[m.end():j - 1]
        port = re.search(r"^\s*listen\s+(\d+)", block, re.M)
        if port:
            blocks[port.group(1)] = block
        i = j
    return blocks


def directive(block: str, name: str) -> list[str]:
    """The values of a directive at the server level (not inside a location)."""
    top = re.sub(r"location[^{]*\{[^}]*\}", "", block)
    return [m.group(1).strip() for m in re.finditer(rf"^\s*{name}\s+([^;]+);", top, re.M)]


def groups(block: str) -> list[str]:
    values = directive(block, "ssl_ecdh_curve")
    return values[-1].split(":") if values else []


# ---- Part A: the lab -------------------------------------------------------------------------------

def answers():
    return tomllib.loads((REPO / "exercises/s09_answers.toml").read_text())


@pytest.mark.parametrize("question, expected", [
    ("edge_group", "X25519MLKEM768"),
    ("backend_group", "X25519"),
    ("older_client_group", "X25519"),
    ("captured_codepoint", "0x11ec"),
    ("no_client_certificate_status", 400),
])
def test_lab_answer(question, expected):
    given = answers()[question]
    if isinstance(expected, str):
        given = str(given).strip().lower()
        expected = expected.lower()
    assert given == expected, f"{question}: look again at the output of make lab-9.8"


# ---- Part B: the proxy configuration ---------------------------------------------------------------

def test_both_listeners_are_there():
    assert {"8444", "9444"} <= set(servers()), "keep both server blocks: 8444 (edge) and 9444 (payments, mTLS)"


def test_edge_prefers_the_hybrid_group():
    g = groups(servers()["8444"])
    assert g, "the edge needs an ssl_ecdh_curve line"
    assert g[0] in PQ_FIRST, f"the edge offers {g[0]} first; put X25519MLKEM768 first"


def test_edge_keeps_classical_fallbacks():
    g = groups(servers()["8444"])
    assert "X25519" in g and ("prime256v1" in g or "P-256" in g), \
        "keep X25519 and prime256v1 after the hybrid group: customers' older clients still need them"


def test_payments_listener_requires_a_client_certificate():
    block = servers()["9444"]
    assert directive(block, "ssl_verify_client") == ["on"], "the payments listener must require a client certificate"
    ca = directive(block, "ssl_client_certificate")
    assert ca and ca[0].endswith("state/pki/internal-ca.crt"), "trust only Harbor Ledger's internal CA for client certificates"


def test_payments_listener_is_hybrid_and_tls13():
    block = servers()["9444"]
    assert groups(block) and groups(block)[0] in PQ_FIRST, "service to service: both ends are ours, so hybrid first"
    assert directive(block, "ssl_protocols") == ["TLSv1.3"]
