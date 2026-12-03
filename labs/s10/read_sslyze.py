"""Read sslyze's JSON report: what a TLS endpoint accepts, in a few lines (lab 10.3).

    python3 labs/s10/read_sslyze.py state/scan/sslyze-api.json
    python3 labs/s10/read_sslyze.py --save state/scan/endpoints.json REPORT.json ...   (input for lab 10.4)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

TLS13_IDS = {"TLS_AES_128_GCM_SHA256": "0x13,0x01", "TLS_AES_256_GCM_SHA384": "0x13,0x02",
             "TLS_CHACHA20_POLY1305_SHA256": "0x13,0x03", "TLS_AES_128_CCM_SHA256": "0x13,0x04",
             "TLS_AES_128_CCM_8_SHA256": "0x13,0x05"}
VERSIONS = [("tls_1_0_cipher_suites", "TLS 1.0"), ("tls_1_1_cipher_suites", "TLS 1.1"),
            ("tls_1_2_cipher_suites", "TLS 1.2"), ("tls_1_3_cipher_suites", "TLS 1.3")]


def endpoint(report: Path) -> dict:
    data = json.loads(report.read_text())
    if "endpoint" in data:  # written by probe_tls.py (openssl s_client), when sslyze cannot scan (section 13)
        return data["endpoint"]
    server = data["server_scan_results"][0]
    loc, res = server["server_location"], server["scan_result"]
    versions, suites = [], []
    for key, label in VERSIONS:
        part = (res.get(key) or {}).get("result")
        if part and part["accepted_cipher_suites"]:
            versions.append(label)
            if label == "TLS 1.3":
                suites = [s["cipher_suite"]["name"] for s in part["accepted_cipher_suites"]]
    groups = res["supported_groups"]["result"]
    cert = res["certificate_info"]["result"]["certificate_deployments"][0]["received_certificate_chain"][0]
    key = cert["public_key"]
    return {
        "host": loc["hostname"], "port": loc["port"], "ip": loc["ip_address"],
        "role": "harbor-ledger" if loc["hostname"].endswith("harborledger.example") and not loc["hostname"].startswith("hybrid.") else "reference",
        "tls_versions": versions,
        "cipher_suites": [{"name": s, "id": TLS13_IDS.get(s, "")} for s in suites],
        "groups": groups["supported_post_quantum_groups"] + groups["supported_elliptic_curve_groups"]
        + groups["supported_finite_field_dh_groups"],
        "post_quantum_groups": groups["supported_post_quantum_groups"],
        "certificate": {"subject": cert["subject"]["rfc4514_string"], "issuer": cert["issuer"]["rfc4514_string"],
                        "key": f'{key["algorithm"]} {key.get("ec_curve_name") or ""} {key["key_size"]}-bit'.replace("  ", " "),
                        "signature": (cert.get("signature_algorithm_oid") or {}).get("name", ""),
                        "not_after": cert["not_valid_after"][:10]},
    }


def show(ep: dict) -> None:
    print(f"  TLS versions accepted:  {', '.join(ep['tls_versions'])}")
    print(f"  TLS 1.3 cipher suites:  {', '.join(s['name'] for s in ep['cipher_suites'])}")
    print(f"  Key-exchange groups:    {', '.join(ep['groups'])}")
    pq = ep["post_quantum_groups"]
    who = "sslyze" if "scanner" not in ep else "probe"
    print(f"  Post-quantum/hybrid:    {', '.join(pq) + f' ({who}: protected against harvest now, decrypt later)' if pq else f'none ({who}: VULNERABLE to harvest now, decrypt later)'}")
    c = ep["certificate"]
    print(f"  Certificate:            {c['subject']}")
    print(f"                          key {c['key']}, signed with {c['signature']}, valid to {c['not_after']}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", type=Path)
    ap.add_argument("reports", nargs="+", type=Path)
    args = ap.parse_args()
    eps = [endpoint(r) for r in args.reports]
    if args.save:
        args.save.write_text(json.dumps({"endpoints": eps}, indent=2) + "\n")
        print(f"Saved: {args.save}")
    else:
        for ep in eps:
            show(ep)


if __name__ == "__main__":
    main()
