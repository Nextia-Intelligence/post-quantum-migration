#!/usr/bin/env bash
# Lab 12.3: roll out a change behind a flag, measure it from the logs, roll it back.
#
# The flag is the [rollout] section of the policy file: it gives tls.groups a new value on a share of new API
# connections. A running `harbor serve` re-reads it on SIGHUP. The lab works on a copy of the policy and its own
# keys in state/s12/rollout/, and sends 48 connections from three kinds of client (clients.py) per step.
#
# 1. Before: the flag is off. What the clients get today.
# 2. Canary: post-quantum only (no X25519 fallback) for 25% of new connections. Measure.
# 3. Roll back: percent = 0, SIGHUP. Measure again.
# 4. A change that passes: SecP384r1MLKEM1024 offered first, 25%, then 100%.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$PWD/bin:$PATH"
export HARBOR_STATE=state/s12/rollout
S=$HARBOR_STATE
PORT=8449
rm -rf "$S" && mkdir -p "$S"
harbor setup >/dev/null
cp config/crypto-policy.toml "$S/policy.toml"
export HARBOR_CRYPTO_POLICY="$S/policy.toml"

harbor serve --port $PORT --payments-port 9449 > "$S/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 100); do grep -q "^public API" "$S/server.log" && break; sleep 0.1; done

mark=1
wait_for() {  # wait until the server log has a line with $1 after the last mark
  for _ in $(seq 100); do tail -n +"$mark" "$S/server.log" | grep -q "$1" && return 0; sleep 0.05; done
  echo "server did not log '$1'"; exit 1
}
step() {  # send the client mix, then measure from the log lines since the last mark
  echo "\$ python3 labs/s12/rollout/clients.py $PORT 48"
  python3 labs/s12/rollout/clients.py $PORT 48
  echo "\$ python3 scripts/rollout_report.py < server.log   (the lines of this step)"
  tail -n +"$mark" "$S/server.log" | python3 scripts/rollout_report.py
}
flag() {  # flag <percent> [value line]: edit the policy copy, then SIGHUP
  cp "$S/policy.toml" "$S/policy.before"
  sed -i -E "s/^percent = [0-9]+ +#/$(printf 'percent = %-24s#' "$1")/" "$S/policy.toml"
  [ -n "${2:-}" ] && sed -i "s/^value = .*/$2/" "$S/policy.toml"
  echo "\$ diff policy.before policy.toml"
  diff "$S/policy.before" "$S/policy.toml" | grep '^[<>]' | sed 's/^/  /' || true
  mark=$(( $(wc -l < "$S/server.log") + 1 ))
  echo "\$ kill -HUP <server pid>"
  kill -HUP $SERVER
}

echo "== 1. Before: the flag is off"
grep -A4 '^\[rollout\]' "$S/policy.toml" | grep -v '^#' | sed 's/^/  /'
step

echo
echo "== 2. Canary: post-quantum only for 25% of new connections"
flag 25
wait_for "rollout on"
tail -n +"$mark" "$S/server.log" | grep "rollout on" | sed 's/^/  server log: /'
step

echo
echo "== 3. Roll back: percent = 0, no restart"
flag 0
wait_for "rollout off"
tail -n +"$mark" "$S/server.log" | grep "rollout off" | sed 's/^/  server log: /'
step

echo
echo "== 4. A change that passes: offer SecP384r1MLKEM1024 first, 25% then 100%"
flag 25 'value = ["SecP384r1MLKEM1024", "X25519MLKEM768", "X25519"]   # the stricter hybrid first, fallback kept'
wait_for "rollout on"
step
echo
flag 100
wait_for "rollout on"
step
