"""Lab 10.4: build Harbor Ledger's CBOM (CycloneDX 1.7) from the scans, then validate it.

Inputs (run make lab-10.2 and make lab-10.3 first; missing inputs are skipped with a note):
- state/scan/code.json        Semgrep findings (lab 10.2). Each rule's metadata.cbom says what it becomes.
- state/scan/deps.json        crypto libraries inside the dependencies (lab 10.2)
- state/scan/endpoints.json   TLS versions, groups and cipher suites seen on the wire (lab 10.3)
- state/pki/*.crt             the certificates (parsed here with pyca/cryptography)
- labs/s10/manual-assets.toml what no scanner can see, written by hand

Output: cbom/harbor-ledger.cdx.json, validated against the CycloneDX 1.7 JSON schema with the CycloneDX Python
library (cyclonedx-python-lib). The file is rebuilt from the scans each time: change the inputs, not the file.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

REPO = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("HARBOR_STATE", REPO / "state"))
OUT = REPO / "cbom" / "harbor-ledger.cdx.json"

sys.path.insert(0, str(REPO / "src"))
from harbor_ledger import __version__  # noqa: E402

# Classical security in bits (NIST SP 800-57 Part 1, table 2) and NIST post-quantum category (0 = none).
CLASSICAL = {"RSA-2048": 112, "RSA-3072": 128, "RSA-4096": 152, "P-256": 128, "P-384": 192, "X25519": 128,
             "Ed25519": 128, "AES-128": 128, "AES-256": 256}
CURVES = {"SECP256R1": "nist/P-256", "SECP384R1": "nist/P-384", "secp256r1": "nist/P-256", "secp384r1": "nist/P-384",
          "X25519": "other/Curve25519", "ed25519": "other/Ed25519"}
SIG_OIDS = {"ecdsa-with-SHA256": "1.2.840.10045.4.3.2", "ecdsa-with-SHA384": "1.2.840.10045.4.3.3",
            "sha256WithRSAEncryption": "1.2.840.113549.1.1.11", "sha384WithRSAEncryption": "1.2.840.113549.1.1.12"}


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


class Bom:
    def __init__(self):
        self.components: dict[str, dict] = {}
        self.provides: dict[str, list[str]] = {}
        self.notes: list[str] = []

    def add(self, ref: str, comp: dict, occurrence: dict | None = None) -> dict:
        comp = self.components.setdefault(ref, {"bom-ref": ref, **comp})
        if occurrence:
            occ = comp.setdefault("evidence", {}).setdefault("occurrences", [])
            if occurrence not in occ:
                occ.append(occurrence)
        return comp


# ------------------------------------------------------------------ 1. code and configuration (Semgrep)

# NIST security category of the post-quantum parameter sets (FIPS 203, FIPS 204).
PQ_LEVEL = {"MLKEM512": 1, "MLKEM768": 3, "MLKEM1024": 5, "MLDSA44": 2, "MLDSA65": 3, "MLDSA87": 5}


def algorithm(name: str, meta: dict) -> dict:
    meta = dict(meta)
    compact = name.upper().replace("-", "")
    if "MLKEM" in compact and meta.get("primitive") == "key-agree":
        meta.update(primitive="kem", family="ML-KEM")  # a hybrid TLS group such as X25519MLKEM768
    props: dict = {}
    if meta.get("primitive"):
        props["primitive"] = meta["primitive"]
    if meta.get("family"):
        props["algorithmFamily"] = meta["family"]
    for key, field in (("mode", "mode"), ("padding", "padding")):
        if meta.get(key):
            props[field] = meta[key]
    if meta.get("functions"):
        props["cryptoFunctions"] = meta["functions"]
    m = re.search(r"(?:RSA|AES|ML-KEM|ML-DSA)-(\d+)|SHA-?(\d{3})|MLKEM(\d+)", name)
    if m:
        props["parameterSetIdentifier"] = next(g for g in m.groups() if g)
    for key, curve in CURVES.items():
        if key in name and "MLKEM" not in compact:
            props["ellipticCurve"] = curve
    for key, bits in CLASSICAL.items():
        if key in name and "MLKEM" not in compact:
            props["classicalSecurityLevel"] = bits
    if "quantum" in meta:
        props["nistQuantumSecurityLevel"] = meta["quantum"]
    if meta.get("primitive") == "key-agree":
        props["nistQuantumSecurityLevel"] = 0  # classical key agreement (ECDH, X25519)
    for key, level in PQ_LEVEL.items():
        if key in compact:
            props["nistQuantumSecurityLevel"] = level
    return {"type": "cryptographic-asset", "name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}


def normalise(name: str) -> str:
    name = re.sub(r"^sha(\d{3})$", r"SHA-\1", name)            # hashlib.sha256 -> SHA-256
    name = re.sub(r"^TLS group (.+)$", r"\1", name)              # TLS group X25519 -> X25519
    return name


def from_code(bom: Bom) -> None:
    path = STATE / "scan" / "code.json"
    if not path.exists():
        bom.notes.append("no state/scan/code.json: run make lab-10.2")
        return
    for r in json.loads(path.read_text())["results"]:
        meta = (r["extra"].get("metadata") or {}).get("cbom") or {}
        asset = meta.get("asset", "none")
        if asset == "none":
            continue
        name = normalise(r["extra"]["message"].split(": ", 1)[0].strip())
        occ = {"location": r["path"], "line": r["start"]["line"], "additionalContext": f"semgrep rule {r['check_id'].rsplit('.', 1)[-1]}"}
        if asset == "algorithm":
            # A TLS group list such as "X25519MLKEM768:X25519" becomes one component per group.
            for one in name.split(":") if name.startswith(("X25519", "x25519", "Sec", "secp")) else [name]:
                ref = f"crypto/algorithm/{slug(one)}"
                bom.add(ref, algorithm(one, meta), occ)
                rule = r["check_id"].rsplit(".", 1)[-1]
                lib = "cryptography" if rule.startswith("pyca-") else "openssl" if rule.startswith(("stdlib-", "hmac")) else None
                if lib and ref not in bom.provides.setdefault(lib, []):
                    bom.provides[lib].append(ref)
        elif asset == "related-crypto-material":
            props: dict = {"type": meta.get("type", "unknown")}
            m = re.search(r"RSA-(\d+)", name)
            if m:
                props["size"] = int(m.group(1))
            elif "SECP256R1" in name or "ed25519" in name.lower():
                props["size"] = 256
            bom.add(f"crypto/key/{slug(name)}", {"type": "cryptographic-asset", "name": name,
                    "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props}}, occ)
        elif asset == "protocol":
            bom.add("crypto/protocol/tls", {"type": "cryptographic-asset", "name": "TLS",
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": meta.get("type", "tls")}}}, occ)


# ------------------------------------------------------------------ 2. certificates on disk

def from_certificates(bom: Bom) -> None:
    certs = sorted((STATE / "pki").glob("*.crt"))
    if not certs:
        bom.notes.append("no certificates in state/pki: run make setup")
        return
    for path in certs:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        sig = cert.signature_algorithm_oid._name  # e.g. ecdsa-with-SHA256
        sig_ref = f"crypto/algorithm/{slug(sig)}"
        family = "ECDSA" if sig.startswith("ecdsa") else "RSASSA-PKCS1" if "RSA" in sig else None
        if sig_ref not in bom.provides.setdefault("cryptography", []):
            bom.provides["cryptography"].append(sig_ref)
        bom.add(sig_ref, {"type": "cryptographic-asset", "name": sig, "cryptoProperties": {"assetType": "algorithm",
                "algorithmProperties": {"primitive": "signature", **({"algorithmFamily": family} if family else {}),
                                        "cryptoFunctions": ["sign", "verify"], "nistQuantumSecurityLevel": 0},
                "oid": cert.signature_algorithm_oid.dotted_string}})
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            kname, size = f"RSA-{key.key_size}", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            kname, size = f"EC {key.curve.name}", key.key_size
        elif isinstance(key, ed25519.Ed25519PublicKey):
            kname, size = "Ed25519", 256
        else:
            kname, size = type(key).__name__, None
        key_ref = f"crypto/key/{slug(path.stem)}-public-key"
        bom.add(key_ref, {"type": "cryptographic-asset", "name": f"{kname} public key ({path.name})",
                "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties":
                                     {"type": "public-key", **({"size": size} if size else {}), "format": "PEM"}}})
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        bom.add(f"crypto/certificate/{slug(path.stem)}", {"type": "cryptographic-asset", "name": cn,
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": cert.subject.rfc4514_string(), "issuerName": cert.issuer.rfc4514_string(),
                    "notValidBefore": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "notValidAfter": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509", "certificateFileExtension": "crt"}}},
                {"location": f"state/pki/{path.name}"})


# ------------------------------------------------------------------ 3. what the endpoints negotiate

def from_endpoints(bom: Bom) -> None:
    path = STATE / "scan" / "endpoints.json"
    if not path.exists():
        bom.notes.append("no state/scan/endpoints.json: run make lab-10.3")
        return
    for ep in json.loads(path.read_text())["endpoints"]:
        if ep.get("role") != "harbor-ledger":
            continue  # the reference endpoint is not part of Harbor Ledger
        refs = []
        for group in ep["groups"]:
            ref = f"crypto/algorithm/{slug(group)}"
            meta = {"primitive": "kem" if "MLKEM" in group.upper() else "key-agree",
                    "family": "ML-KEM" if "MLKEM" in group.upper() else "ECDH", "functions": ["keygen"],
                    "quantum": 0}
            bom.add(ref, algorithm(group, meta), {"location": f"https://{ep['host']}:{ep['port']}", "additionalContext": "sslyze --supported_groups"})
            refs.append(ref)
            if ref not in bom.provides.setdefault("openssl", []):
                bom.provides["openssl"].append(ref)
        suites = [{"name": s["name"], "identifiers": s["id"].split(","), "tlsGroups": ep["groups"]} for s in ep["cipher_suites"]]
        tls = bom.add("crypto/protocol/tls", {"type": "cryptographic-asset", "name": "TLS",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}}})
        props = tls["cryptoProperties"]["protocolProperties"]
        props["version"] = ep["tls_versions"][-1].replace("TLS ", "")
        props["cipherSuites"] = suites
        props["cryptoRefArray"] = refs
        tls.setdefault("evidence", {}).setdefault("occurrences", []).append(
            {"location": f"https://{ep['host']}:{ep['port']}", "additionalContext": "sslyze, testssl.sh"})


# ------------------------------------------------------------------ 4. libraries (dependencies)

def from_dependencies(bom: Bom) -> dict[str, str]:
    path = STATE / "scan" / "deps.json"
    if not path.exists():
        bom.notes.append("no state/scan/deps.json: run make lab-10.2")
        return {}
    deps = json.loads(path.read_text())
    refs = {}
    for pkg in deps["packages"]:
        ref = f"pkg:pypi/{pkg['package'].lower()}@{pkg['version']}"
        bundled = sorted({lib for b in pkg["binaries"] for lib in b["libraries"]})
        bom.add(ref, {"type": "library", "name": pkg["package"], "version": pkg["version"], "purl": ref,
                      "properties": [{"name": "harbor:bundles", "value": lib} for lib in bundled]})
        refs[pkg["package"].lower()] = ref
    m = re.match(r"OpenSSL (\S+)", deps["system"]["python ssl module"])
    if m:
        ref = f"pkg:generic/openssl@{m.group(1)}"
        bom.add(ref, {"type": "library", "name": "OpenSSL", "version": m.group(1), "purl": ref,
                      "description": "Used by Python's ssl and hashlib modules (Harbor Ledger's TLS), curl and OpenSSH"})
        refs["openssl"] = ref
    return refs


# ------------------------------------------------------------------ 5. what no scanner sees

def from_manual(bom: Bom) -> None:
    path = REPO / "labs/s10/manual-assets.toml"
    for item in tomllib.loads(path.read_text()).get("asset", []):
        ref = f"crypto/manual/{slug(item['name'])}"
        asset = item.get("asset_type", "algorithm")
        props = {k: v for k, v in item.items() if k in ("primitive", "algorithmFamily", "parameterSetIdentifier", "mode")}
        crypto: dict = {"assetType": asset}
        if asset == "algorithm":
            crypto["algorithmProperties"] = props
        elif asset == "protocol":
            crypto["protocolProperties"] = {"type": item.get("protocol", "unknown")}
        properties = [{"name": "harbor:source", "value": "manual (no scanner sees it)"}]
        for key in ("where", "owner", "status"):
            if item.get(key):
                properties.append({"name": f"harbor:{key}", "value": item[key]})
        bom.add(ref, {"type": "cryptographic-asset", "name": item["name"], "description": item.get("description", ""),
                      "cryptoProperties": crypto, "properties": properties})


# ------------------------------------------------------------------ build, validate, write

def build() -> tuple[dict, list[str]]:
    bom = Bom()
    from_code(bom)
    from_certificates(bom)
    from_endpoints(bom)
    libs = from_dependencies(bom)
    from_manual(bom)

    # Which library runs each algorithm (CycloneDX 1.6+ "provides" in the dependency graph).
    dependencies = [{"ref": "harbor-ledger", "dependsOn": sorted(libs.values())}] if libs else []
    for name, ref in sorted(libs.items()):
        if bom.provides.get(name):
            dependencies.append({"ref": ref, "provides": sorted(bom.provides[name])})
    components = [bom.components[k] for k in sorted(bom.components)]
    body = json.dumps(components, sort_keys=True)
    doc = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'harborledger.example/cbom/' + body)}",
        "version": 1,
        "metadata": {
            "tools": {"components": [
                {"type": "application", "name": "semgrep", "description": "code and configuration (lab 10.2)"},
                {"type": "application", "name": "sslyze", "description": "TLS endpoints (lab 10.3)"},
                {"type": "application", "name": "build_cbom.py", "description": "this script (lab 10.4)"},
            ]},
            "component": {"type": "application", "bom-ref": "harbor-ledger", "name": "harbor-ledger", "version": __version__,
                          "description": "Harbor Ledger, the course's fictional invoicing service"},
        },
        "components": components,
        "dependencies": dependencies,
    }
    return doc, bom.notes


def validate(text: str, version: str = "1.7") -> str | None:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(SchemaVersion.from_version(version)).validate_str(text)
    return str(error) if error else None


def main() -> int:
    doc, notes = build()
    text = json.dumps(doc, indent=2) + "\n"
    for note in notes:
        print(f"note: {note}")
    error = validate(text)
    if error:
        print(f"CBOM is NOT valid CycloneDX 1.7:\n{error}")
        return 1
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(text)
    comps = doc["components"]
    count = lambda kind: sum(1 for c in comps if c.get("cryptoProperties", {}).get("assetType") == kind)
    print(f"== {OUT.relative_to(REPO)}  (CycloneDX {doc['specVersion']})")
    print(f"  algorithms: {count('algorithm')}  certificates: {count('certificate')}  protocols: {count('protocol')}  "
          f"keys and secrets: {count('related-crypto-material')}  libraries: {sum(1 for c in comps if c['type'] == 'library')}")
    vulnerable = [c["name"] for c in comps if c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("nistQuantumSecurityLevel") == 0]
    print(f"  quantum-vulnerable algorithms (nistQuantumSecurityLevel 0): {', '.join(sorted(vulnerable))}")
    level = lambda c: c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("nistQuantumSecurityLevel")
    pq = [f"{c['name']} ({level(c)})" for c in comps if (level(c) or 0) >= 1 and c["bom-ref"].startswith("crypto/algorithm/")]
    print(f"  post-quantum algorithms (nistQuantumSecurityLevel): {', '.join(sorted(pq))}")
    manual = [c["name"] for c in comps if c["bom-ref"].startswith("crypto/manual/")]
    print(f"  written by hand (manual-assets.toml): {', '.join(manual) or 'none'}")
    print("Valid: CycloneDX 1.7 JSON schema (cyclonedx-python-lib JsonStrictValidator)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
