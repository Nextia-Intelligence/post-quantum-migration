#!/usr/bin/env bash
# Lab 11.3: a check that fails on a weak or deprecated algorithm.
#
# 1. The check on Harbor Ledger as it is: PASS, with every legacy use listed and its expiry date.
# 2. Two changes a developer might make (in a copy of the code): ES256 tokens again, and SHA-1 for one partner's
#    webhooks. The check fails, and names the file and the line.
# 3. The same code on the day after the first legacy entry expires (2027-04-01 at s11, when that was the ES256
#    transition): the check fails without any code change.
# 4. The CI job that runs the check on every pull request (an example for GitHub Actions; not run here).
#
# The date is pinned to the day the lectures were recorded, so your output matches the video. To use today's date:
# LAB_TODAY=$(date +%F) make lab-11.3, or just make crypto-check.
set -uo pipefail
cd "$(dirname "$0")/../../.."
TODAY="${LAB_TODAY:-2026-12-03}"

echo "== 1. Harbor Ledger as it is"
echo "\$ python3 scripts/crypto_check.py --today $TODAY"
python3 scripts/crypto_check.py --today "$TODAY"
echo "exit code: $?"

echo
echo "== 2. Two weak changes, in a copy of the code"
W=/tmp/s11-weak
rm -rf "$W" && mkdir -p "$W"
cp -r config src ssh scripts "$W"/
sed -i 's/^sign = "ML-DSA-65"                    #/sign = "ES256"                        #/' "$W/config/crypto-policy.toml"
sed -i 's/^WEBHOOK_MAC = crypto_policy.hmac_hash()/WEBHOOK_MAC = crypto_policy.hmac_hash()\nLEGACY_PARTNER_MAC = hashlib.sha1  # Tidewater only supports SHA-1/' "$W/src/harbor_ledger/webhooks.py"
echo "\$ diff -r . $W   (excerpt)"
diff config/crypto-policy.toml "$W/config/crypto-policy.toml" | grep '^[<>]' | sed 's/^/  config\/crypto-policy.toml  /'
diff src/harbor_ledger/webhooks.py "$W/src/harbor_ledger/webhooks.py" | grep '^[<>]' | sed 's/^/  src\/harbor_ledger\/webhooks.py  /'
echo "\$ python3 scripts/crypto_check.py --root $W --today $TODAY   (FAIL lines only)"
python3 scripts/crypto_check.py --root "$W" --today "$TODAY" | grep -E "FAIL|^==" 
echo "exit code: ${PIPESTATUS[0]}"

echo
echo "== 3. No code change, but time passes"
LATER="$(python3 -c "import datetime as d, tomllib; print(min(e['expires'] for e in tomllib.load(open('config/crypto-rules.toml','rb'))['legacy']) + d.timedelta(days=1))")"
echo "\$ python3 scripts/crypto_check.py --today $LATER   (FAIL lines only)"
python3 scripts/crypto_check.py --today "$LATER" | grep -E "FAIL|^=="
echo "exit code: ${PIPESTATUS[0]}"

echo
echo "== 4. In CI: .github/workflows/crypto-policy.yml (example, not run against GitHub in this course)"
grep -E "^on:|pull_request|push:|schedule|cron|uses:|run:" .github/workflows/crypto-policy.yml | sed 's/^/  /'
exit 0
