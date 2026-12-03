#!/usr/bin/env bash
# Capstone, backlog item 1 (backup-v1-restore): upgrade every v1 backup, then remove the v1 path.
#
# 1. Before: three v1 backups in the bucket (AES-128-GCM, data key wrapped with RSA-2048), as a state/ from s12 has.
# 2. The one-time job: every file upgraded to v2, restored by Harbor Ledger, and only then the v1 file deleted.
# 3. Verify: harbor backup restore on every v2 copy; no v1 file left; then the RSA key goes.
# 4. This release reads v2 only: a v1 copy someone took before the upgrade is refused (and is still RSA-wrapped).
# Everything goes to state/s13/backups/ (your own state/ is not changed).
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s13/backups
S=$HARBOR_STATE
B=$S/bucket
rm -rf "$S" && mkdir -p "$B"
harbor setup >/dev/null
short() { sed "s#$S/##g"; }
header() {
  python3 - "$@" <<'PY'
import json, sys
from pathlib import Path
for f in sys.argv[1:]:
    h = json.loads(Path(f).read_text())["header"]
    print(f"  {Path(f).name:<27} {h['format']:<18} {h['cipher']:<12} {h['key_wrap']}")
PY
}

echo "== 1. Before: the v1 backups in the bucket"
for month in 2025-10 2025-11 2025-12; do
  python3 -c "import sys; sys.path.insert(0, 'labs/s06/backup-migration'); from pathlib import Path; from make_v1_backup import create_v1; create_v1(Path(sys.argv[1]))" "$B/ledger-$month.v1.json"
done
header "$B"/*.json
cp "$B/ledger-2025-10.v1.json" "$S/copy-taken-earlier.v1.json"   # someone copied one before the upgrade
echo "  the key that opens them: keys/backup-wrap-rsa2048.key (RSA-2048)"

echo
echo "== 2. The one-time upgrade job (the v1 reader, one last time)"
echo "\$ python3 labs/s13/backups/upgrade_v1.py bucket/*.v1.json"
python3 labs/s13/backups/upgrade_v1.py "$B"/*.v1.json
header "$B"/*.json

echo
echo "== 3. Verify: Harbor Ledger restores every v2 copy"
for f in "$B"/*.json; do
  echo "\$ harbor backup restore $(basename "$f")"
  harbor backup restore "$f" | short | sed 's/^/  /'
done
echo "  v1 files left in the bucket: $(find "$B" -name '*.v1.json' | wc -l | tr -d ' ')"
echo "\$ rm keys/backup-wrap-rsa2048.key   (nothing in the bucket needs it now)"
rm "$S/keys/backup-wrap-rsa2048.key"

echo
echo "== 4. This release reads v2 only"
echo "\$ harbor backup restore copy-taken-earlier.v1.json   (a copy someone took before the upgrade)"
harbor backup restore "$S/copy-taken-earlier.v1.json" 2>&1 | short | sed 's/^/  /' || true
header "$S/copy-taken-earlier.v1.json"
echo "  Upgrading protects the copies we hold. A copy taken before stays RSA-wrapped."
