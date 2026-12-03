"""Checks for exercise 10. Run: make check-s10 (in the section 10 image, after make lab-10.2 and make lab-10.3).

The expected answers are not written here: each check reads your own scan results in state/scan/ or the code,
so the checks still hold after you change Harbor Ledger.
"""

import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
STATE = Path(os.environ.get("HARBOR_STATE", REPO / "state"))
SCAN = STATE / "scan"


def answers():
    return tomllib.loads((REPO / "exercises/s10_answers.toml").read_text())


def scan_file(name: str, lab: str) -> Path:
    path = SCAN / name
    if not path.exists():
        pytest.fail(f"{path} is missing: run make {lab} first")
    return path


def norm(items):
    return sorted(i.strip().lower() for i in items)


# ---- Part A: read the scans --------------------------------------------------------------------

def endpoints():
    return {e["host"].split(".")[0]: e for e in json.loads(scan_file("endpoints.json", "lab-10.3").read_text())["endpoints"]}


def test_api_groups():
    assert norm(answers()["api_key_exchange_groups"]) == norm(endpoints()["api"]["groups"]), \
        "look at 'Key-exchange groups' for api.harborledger.example"


def test_payments_certificate_key():
    eps = json.loads(scan_file("endpoints.json", "lab-10.3").read_text())["endpoints"]
    payments = next(e for e in eps if e["host"].startswith("payments."))
    assert norm([answers()["payments_certificate_key"]]) == norm([payments["certificate"]["key"]]), \
        "look at the 'key' line under Certificate for payments.internal.harborledger.example"


def test_bundled_openssl():
    deps = json.loads(scan_file("deps.json", "lab-10.2").read_text())
    libs = [lib for p in deps["packages"] if p["package"].lower() == "cryptography" for b in p["binaries"] for lib in b["libraries"]]
    assert libs, "lab 10.2 found no crypto library inside the cryptography package"
    assert f"OpenSSL {answers()['cryptography_bundled_openssl'].strip()}" in libs, "the version inside cryptography, not the system one"


def test_theia_found_nothing_in():
    bom = json.loads(scan_file("theia.cdx.json", "lab-10.3").read_text())
    found = {o["location"] for c in bom.get("components") or [] for o in c.get("evidence", {}).get("occurrences", [])}
    files = {str(p.relative_to(STATE)) for d in ("pki", "keys") for p in (STATE / d).glob("*") if p.is_file()}
    assert norm(answers()["theia_found_nothing_in"]) == norm(files - found)


def test_webhook_hmac_line():
    given = answers()["webhook_hmac_line"].strip()
    m = re.fullmatch(r"(src/harbor_ledger/webhooks\.py):(\d+)", given)
    assert m, "write it as src/harbor_ledger/webhooks.py:<line>"
    src = (REPO / m.group(1)).read_text().splitlines()
    start = next(i for i, l in enumerate(src) if l.startswith("def sign("))
    end = next(i for i in range(start + 1, len(src)) if src[i].startswith("def "))
    expected = [i + 1 for i in range(start, end) if "hmac.new(" in src[i]]
    assert int(m.group(2)) in expected, "the line inside sign() that calls hmac.new"


# ---- Part B: your Semgrep rules -----------------------------------------------------------------

def my_findings():
    if not shutil.which("semgrep"):
        pytest.skip("needs Semgrep: run make check-s10 (section 10 image)")
    out = subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--quiet", "--json",
                          "--config", "labs/s10/rules/my-rules.yml", "src", "ssh"], cwd=REPO, capture_output=True, text=True)
    data = json.loads(out.stdout or "{}")
    assert not data.get("errors"), f"Semgrep cannot read my-rules.yml: {data.get('errors')}"
    return data.get("results", [])


def lines_with(path: str, text: str) -> set:
    return {(path, i + 1) for i, l in enumerate((REPO / path).read_text().splitlines()) if text in l and not l.lstrip().startswith("#")}


def test_rule_hmac_use():
    results = [r for r in my_findings() if r["check_id"].endswith("hmac-use")]
    got = {(r["path"], r["start"]["line"]) for r in results}
    expected = set()
    for p in (REPO / "src").rglob("*.py"):
        expected |= lines_with(str(p.relative_to(REPO)), "hmac.new(")
    assert got == expected, f"hmac-use should find exactly the hmac.new calls: {sorted(expected)}"
    assert all(":" in r["extra"]["message"] for r in results), "start the message with the asset name and a colon"
    cbom = results[0]["extra"]["metadata"].get("cbom", {})
    assert cbom.get("asset") == "algorithm" and cbom.get("primitive") == "mac" and cbom.get("family") == "HMAC"


def test_rule_jwt_algs():
    results = [r for r in my_findings() if r["check_id"].endswith("jwt-algs")]
    src = (REPO / "src/harbor_ledger/tokens.py").read_text().splitlines()
    expected = {("src/harbor_ledger/tokens.py", i + 1) for i, l in enumerate(src) if re.match(r"(JWT_ALG|ACCEPTED_ALGS)\s*=", l)}
    assert expected, "tokens.py has no JWT_ALG or ACCEPTED_ALGS line"
    assert {(r["path"], r["start"]["line"]) for r in results} == expected, \
        f"jwt-algs should find exactly the JWT_ALG and ACCEPTED_ALGS lines: {sorted(expected)}"
    assert "cbom" in results[0]["extra"].get("metadata", {}), "add metadata.cbom (asset: none is fine)"


# ---- Part C: the CBOM --------------------------------------------------------------------------

def test_manual_database_disk():
    assets = tomllib.loads((REPO / "labs/s10/manual-assets.toml").read_text()).get("asset", [])
    disk = [a for a in assets if "database disk" in a["name"].lower()]
    assert disk, 'add an asset whose name contains "database disk"'
    assert disk[0].get("algorithmFamily") == "AES" and str(disk[0].get("parameterSetIdentifier")) == "256"


def test_cbom():
    path = REPO / "cbom/harbor-ledger.cdx.json"
    assert path.exists(), "run make lab-10.4"
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(path.read_text()) is None, "not valid CycloneDX 1.7"
    comps = json.loads(path.read_text())["components"]
    algo = lambda c: c.get("cryptoProperties", {}).get("algorithmProperties", {})
    hmac = [c for c in comps if algo(c).get("algorithmFamily") == "HMAC"]
    assert hmac and any("webhooks.py" in o["location"] for o in hmac[0].get("evidence", {}).get("occurrences", [])), \
        "the HMAC from your hmac-use rule is not in the CBOM: rerun make lab-10.2, then make lab-10.4"
    assert any("database disk" in c["name"].lower() for c in comps), "the database disk is not in the CBOM: rerun make lab-10.4"
    tls = [c for c in comps if c.get("cryptoProperties", {}).get("protocolProperties", {}).get("cipherSuites")]
    assert tls, "the TLS endpoint scan is not in the CBOM: run make lab-10.3, then make lab-10.4"
