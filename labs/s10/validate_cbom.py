"""Validate a CycloneDX file (a CBOM or an SBOM) against its schema, with the CycloneDX Python library.

    python3 labs/s10/validate_cbom.py cbom/harbor-ledger.cdx.json

The schema version comes from the file's specVersion (1.6 for CBOMkit-theia, 1.7 for our CBOM).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def main(path: Path) -> int:
    text = path.read_text()
    version = json.loads(text)["specVersion"]
    error = JsonStrictValidator(SchemaVersion.from_version(version)).validate_str(text)
    if error:
        first = str(error).strip().splitlines()[0]
        print(f"NOT valid CycloneDX {version}: {first[:160]}")
        return 1
    print(f"Valid CycloneDX {version}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
