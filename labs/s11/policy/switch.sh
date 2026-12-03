#!/usr/bin/env bash
# Lab 11.2: Harbor Ledger's algorithms come from one file, config/crypto-policy.toml. Change one line, not the code.
#
# 1. The effective policy, and the modules that read it.
# 2. Session tokens move from ML-DSA-65 to ML-DSA-87: one line in a copy of the policy. Old tokens still verify;
#    a server still on the old policy refuses the new tokens (so: accept everywhere first, then sign).
# 3. The API adds a TLS group (SecP384r1MLKEM1024) in front of the old one: both kinds of client still connect.
# The copies of the policy and the keys go to state/s11/switch/, so your own state/ is not changed.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s11/switch
S=$HARBOR_STATE
rm -rf "$S" && mkdir -p "$S"
harbor setup >/dev/null

echo "== 1. One place for the choices"
echo "\$ harbor policy"
harbor policy
echo
echo "\$ grep -c 'crypto_policy' src/harbor_ledger/*.py   (modules that read it)"
grep -c 'crypto_policy' src/harbor_ledger/{tls,pki,tokens,releases,backups,webhooks}.py | sed 's/^/  /'

echo
echo "== 2. Tokens: ML-DSA-65 -> ML-DSA-87, by configuration"
OLD_TOKEN="$(harbor token issue)"
sed -e 's/^sign = "ML-DSA-65"                    #/sign = "ML-DSA-87"                    #/' \
    -e 's/^accept = \["ML-DSA-65", "ES256"\]/accept = ["ML-DSA-87", "ML-DSA-65", "ES256"]/' \
    config/crypto-policy.toml > "$S/policy.toml"
echo "\$ diff config/crypto-policy.toml $S/policy.toml"
diff config/crypto-policy.toml "$S/policy.toml" | sed 's/^/  /' || true
export HARBOR_CRYPTO_POLICY="$S/policy.toml"
harbor setup >/dev/null   # adds the missing key: keys/jwt-mldsa87.key
NEW_TOKEN="$(harbor token issue)"
python3 - "$OLD_TOKEN" "$NEW_TOKEN" <<'PY'
import base64, json, sys
for label, t in (("token issued before the switch", sys.argv[1]), ("token issued after the switch", sys.argv[2])):
    h, _, s = t.split(".")
    header = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    sig = len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    print(f"  {label}: alg {header['alg']}, kid {header['kid']}, signature {sig} bytes, token {len(t)} characters")
PY
echo "\$ harbor token verify <token issued before the switch>"
harbor token verify "$OLD_TOKEN" | grep -E '"sub"' | sed 's/^ */  verified: /'
echo "\$ harbor token verify <token issued after the switch>"
harbor token verify "$NEW_TOKEN" | grep -E '"sub"' | sed 's/^ */  verified: /'
unset HARBOR_CRYPTO_POLICY
echo "\$ harbor token verify <token issued after the switch>   (a server still on the old policy)"
harbor token verify "$NEW_TOKEN" 2>&1 | tail -1 | sed 's/^/  /' || true

echo
echo "== 3. TLS: add SecP384r1MLKEM1024 in front, keep X25519MLKEM768 for today's clients"
sed -e 's/^groups = \["X25519MLKEM768", "X25519"\]/groups = ["SecP384r1MLKEM1024", "X25519MLKEM768", "X25519"]/' \
    config/crypto-policy.toml > "$S/policy-tls.toml"
echo "\$ diff config/crypto-policy.toml $S/policy-tls.toml"
diff config/crypto-policy.toml "$S/policy-tls.toml" | sed 's/^/  /' || true
HARBOR_CRYPTO_POLICY="$S/policy-tls.toml" harbor serve --port 8447 --payments-port 9447 > "$S/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/8447) 2>/dev/null && break; sleep 0.1; done
echo "\$ harbor invoice   (a client with the old policy)"
harbor invoice --port 8447 2>&1 >/dev/null | grep '^TLS' | sed 's/^/  /'
echo "\$ HARBOR_CRYPTO_POLICY=$S/policy-tls.toml harbor invoice   (a client with the new policy)"
HARBOR_CRYPTO_POLICY="$S/policy-tls.toml" harbor invoice --port 8447 2>&1 >/dev/null | grep '^TLS' | sed 's/^/  /'
