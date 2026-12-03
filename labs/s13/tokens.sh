#!/usr/bin/env bash
# Capstone, backlog item 2 (es256-transition): end the ES256 transition. Every token is ML-DSA; old ones are refused.
#
# 1. The policy now: tokens.accept has ML-DSA-65 only (ES256 is gone), tokens live one hour.
# 2. An ES256 token, signed the way Harbor Ledger did before section 7, with an hour left: refused.
# 3. A new token: ML-DSA-65, verified.
# 4. The keys: no ES256 key any more.
# Everything goes to state/s13/tokens/ (your own state/ is not changed).
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s13/tokens
S=$HARBOR_STATE
rm -rf "$S" && mkdir -p "$S"
harbor setup >/dev/null
hdr() { python3 -c "import base64,json,sys; h=sys.argv[1].split('.')[0]; print(json.dumps(json.loads(base64.urlsafe_b64decode(h+'='*(-len(h)%4)))))" "$1"; }

echo "== 1. The policy"
echo "\$ harbor policy | grep tokens"
harbor policy | grep tokens

echo
echo "== 2. A token from before section 7 (ES256), still within its hour"
OLD="$(python3 labs/s13/tokens/es256_token.py)"
echo "  header: $(hdr "$OLD")"
echo "\$ harbor token verify <the ES256 token>"
harbor token verify "$OLD" 2>&1 | sed 's/^/  /' || true

echo
echo "== 3. A token Harbor Ledger issues now"
NEW="$(harbor token issue)"
echo "  header: $(hdr "$NEW" | cut -c1-60)…"
echo "\$ harbor token verify <the new token>"
harbor token verify "$NEW" | grep -E '"sub"|"role"' | sed 's/^/  /'

echo
echo "== 4. The token keys"
echo "\$ ls keys/jwt-*"
ls "$S"/keys/jwt-* | sed "s#$S/##; s/^/  /"
