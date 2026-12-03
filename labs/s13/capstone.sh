#!/usr/bin/env bash
# make capstone: the whole verification of Harbor Ledger after the migration (section 13), in one run.
#
# Runs on your machine and calls make for each step (each step starts its own container). The CBOM steps need the
# scanner image: make build-s10 once. A state/ made before section 13 still holds the old keys (an RSA internal
# chain, the ES256 and RSA backup keys); it is moved to state.before-s13/ so this run starts from this release.
set -uo pipefail
cd "$(dirname "$0")/../.."
LOG=state/capstone
legacy=""
[ -f state/keys/jwt-es256.key ] && legacy="$legacy jwt-es256.key"
[ -f state/keys/backup-wrap-rsa2048.key ] && legacy="$legacy backup-wrap-rsa2048.key"
[ -f state/pki/internal-ca.crt ] && [ ! -f state/pki/internal-ca.key ] && legacy="$legacy internal-ca.crt(RSA)"
if [ -n "$legacy" ]; then
  rm -rf state.before-s13 && mv state state.before-s13
  echo "state/ had keys from before section 13 (${legacy# }): moved to state.before-s13/"
fi
mkdir -p "$LOG"

STEPS=(test demo smoke ssh-demo crypto-check deps-check lab-12.1 lab-10.2 lab-10.3 lab-10.4)
failed=0
printf "%-14s %-6s %6s   %s\n" "make" "result" "time" "what it showed"
for t in "${STEPS[@]}"; do
  start=$(date +%s)
  if make -s "$t" > "$LOG/$t.log" 2>&1; then result=PASS; else result=FAIL; failed=$((failed + 1)); fi
  secs=$(( $(date +%s) - start ))
  case "$t" in
    test)         what="$(grep -E '[0-9]+ passed' "$LOG/$t.log" | tail -1 | sed -E 's/ in [0-9.]+s.*//')" ;;
    demo)         what="$(grep -cE '^== ' "$LOG/$t.log") steps; $(grep -m1 '^TLS:' "$LOG/$t.log" | sed 's/, server certificate.*//')" ;;
    smoke)        what="$(grep -m1 'agree on the shared secret' "$LOG/$t.log")" ;;
    ssh-demo)     what="$(grep -m1 'kex: algorithm' "$LOG/$t.log" | sed 's/.*kex: /kex /'), host key $(grep -m1 'host key algorithm' "$LOG/$t.log" | sed 's/.*: //')" ;;
    crypto-check) what="$(grep '^== ' "$LOG/$t.log" | sed 's/^== //; s/; next expiry.*//')" ;;
    deps-check)   what="$(grep '^== ' "$LOG/$t.log" | sed 's/^== //')" ;;
    lab-12.1)     what="backlog: $(grep -c '^     next:' "$LOG/$t.log") items, watch list: $(grep -c '^     waits for:' "$LOG/$t.log")" ;;
    lab-10.2)     what="code and dependency scans in state/scan/" ;;
    lab-10.3)     what="endpoint and key-file scans in state/scan/" ;;
    lab-10.4)     what="$(grep -m1 'Valid:' "$LOG/$t.log" | sed 's/ (cyclonedx.*//')" ;;
  esac
  what="$(printf '%s' "$what" | tr -d '\r')"   # ssh -v ends its lines with \r
  printf "%-14s %-6s %5ss   %s\n" "$t" "$result" "$secs" "${what:-see $LOG/$t.log}"
done

echo
if docker run --rm -v "$PWD":/lab -w /lab "${IMAGE_S10:-post-quantum-lab:2}" python3 labs/s13/cbom_summary.py > "$LOG/cbom.log" 2>&1; then
  cat "$LOG/cbom.log"
else
  cat "$LOG/cbom.log"; failed=$((failed + 1))
fi
echo
if [ "$failed" -eq 0 ]; then
  echo "== CAPSTONE PASS: every step passed; logs in $LOG/"
else
  echo "== CAPSTONE FAIL: $failed step(s) failed; logs in $LOG/"
  exit 1
fi
