#!/usr/bin/env bash
# Lab 6.4: Harbor Ledger's backups after the move to ML-KEM. An old backup (v1, RSA) and a new one (v2, ML-KEM),
# both restored, then the old one upgraded. Files stay in state/lab-6.4/.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE="${HARBOR_STATE:-state}"
W="$HARBOR_STATE/lab-6.4"
rm -rf "$W" && mkdir -p "$W"
harbor setup >/dev/null
if ! python3 -c "import sys; sys.path.insert(0, 'src'); from harbor_ledger import backups; sys.exit('harbor-backup-v1' not in backups.READ_FORMATS)"; then
  echo "Lab 6.4 restores and upgrades an old v1 backup with Harbor Ledger. Section 13 (the capstone) upgraded every"
  echo "v1 backup and removed the v1 reader, so Harbor Ledger refuses v1 files now (labs/s13/backups.sh shows it)."
  echo "To run this lab as lecture 6.4 shows it:"
  echo "  git checkout s06-solution    (any tag from s06 to s12 works; git checkout main to come back)"
  exit 0
fi

run() { echo "\$ $*"; "$@"; }
section() { echo; echo "== $1"; }
fields() {
  python3 - "$1" <<'EOF'
import base64, json, sys
e = json.load(open(sys.argv[1]))
print("header:", json.dumps({k: e["header"][k] for k in ("format", "cipher", "key_wrap")}))
for k, v in e.items():
    if k != "header":
        print(f"  {k:<15}{len(base64.b64decode(v)):>6} bytes")
EOF
}

section "1. An old backup, written the way Harbor Ledger did before this section"
echo "\$ python3 labs/s06/backup-migration/make_v1_backup.py $W/old.backup.json"
python3 labs/s06/backup-migration/make_v1_backup.py "$W/old.backup.json" >/dev/null
fields "$W/old.backup.json"

section "2. A new backup"
run harbor backup create
NEW="$(ls -t "$HARBOR_STATE"/backups/*.json | head -1)"
cp "$NEW" "$W/new.backup.json"
fields "$W/new.backup.json"

section "3. Restore both"
run harbor backup restore "$W/old.backup.json"
run harbor backup restore "$W/new.backup.json"

section "4. Upgrade the old backup to v2"
run harbor backup upgrade "$W/old.backup.json"

section "5. The backup keys: the new ML-KEM key, and the old RSA key kept for old backups"
for f in backup-wrap-mlkem768.key backup-wrap-mlkem768.pub backup-wrap-rsa2048.key backup-wrap-rsa2048.pub; do
  printf '  %-26s %5s bytes\n' "$f" "$(wc -c < "$HARBOR_STATE/keys/$f" | tr -d ' ')"
done
run openssl pkey -in "$HARBOR_STATE/keys/backup-wrap-mlkem768.key" -noout
echo "OpenSSL reads the ML-KEM key that Python wrote (seed form, PKCS#8)"
