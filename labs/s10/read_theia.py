"""Read the CBOM that CBOMkit-theia wrote for state/pki and state/keys (lab 10.3).

Prints what it found in each file, then the files it found nothing in, then whether its CBOM is valid
CycloneDX (theia writes specVersion 1.6).
"""

from __future__ import annotations

import json
import textwrap
import os
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("HARBOR_STATE", REPO / "state"))


def main(path: Path) -> int:
    bom = json.loads(path.read_text())
    found = defaultdict(list)
    for c in bom.get("components") or []:
        kind = c.get("cryptoProperties", {}).get("assetType", c["type"])
        for occ in c.get("evidence", {}).get("occurrences", []):
            found[occ["location"]].append(f"{kind}: {c['name']}")
    print(f"  CycloneDX {bom['specVersion']}, {len(bom.get('components') or [])} components")
    for loc in sorted(found):
        certs = [x for x in found[loc] if x.startswith("certificate")]
        keys = [x.split(": ", 1)[1] for x in found[loc] if x.startswith("related-crypto-material")]
        what = certs[0] if certs else f"key: {', '.join(keys)}" if keys else found[loc][0]
        print(f"  {loc:<30} {what}")
    files = sorted(str(p.relative_to(STATE)) for d in ("pki", "keys") for p in (STATE / d).glob("*") if p.is_file())
    missed = [f for f in files if f not in found]
    print(f"  Nothing found in {len(missed)} of {len(files)} files:")
    for line in textwrap.wrap(", ".join(missed), 96):
        print(f"    {line}")

    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    error = JsonStrictValidator(SchemaVersion.from_version(bom["specVersion"])).validate_str(path.read_text())
    print(f"  Schema check (CycloneDX {bom['specVersion']}): {'valid' if not error else 'NOT valid: ' + str(error).splitlines()[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
