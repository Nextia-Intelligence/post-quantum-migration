#!/usr/bin/env bash
# Harbor Ledger admin SSH, as it is today: post-quantum key exchange (OpenSSH's default, mlkem768x25519-sha256) and
# ssh-mldsa44-ed25519 host and user keys (section 13).
# Starts sshd on 127.0.0.1:2222 inside the container, connects once, and stops it.
set -euo pipefail
cd "$(dirname "$0")/.."

D=/tmp/harbor-ssh
rm -rf "$D" && mkdir -p "$D"
id harbor-admin >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --password '*' harbor-admin

echo "== Keys (ssh-mldsa44-ed25519)"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "harbor-ledger host key" -f "$D/ssh_host_mldsa44_ed25519_key"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "ben.okafor@harborledger.example" -f "$D/admin_mldsa44_ed25519"
cp "$D/admin_mldsa44_ed25519.pub" "$D/authorized_keys"
ssh-keygen -l -f "$D/ssh_host_mldsa44_ed25519_key.pub"
ssh-keygen -l -f "$D/admin_mldsa44_ed25519.pub"

echo
echo "== sshd: check the configuration, then start"
"$(command -v sshd)" -t -f ssh/sshd_config
"$(command -v sshd)" -f ssh/sshd_config -E "$D/sshd.log"
trap 'kill "$(cat $D/sshd.pid)" 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ -s "$D/sshd.pid" ] && break; sleep 0.1; done

echo
echo "== Connect as the admin"
echo "\$ ssh -F ssh/ssh_config harbor-admin 'echo connected as \$(whoami)'"
ssh -v -F ssh/ssh_config harbor-admin 'echo connected as $(whoami)' 2> "$D/ssh-client.log"
echo
echo "What the client saw (from ssh -v):"
grep -E "Remote protocol version|kex: algorithm|kex: host key algorithm|Server host key|Authenticated to|post-quantum" "$D/ssh-client.log" | sed 's/^/  /' || true
echo
echo "What the server logged:"
grep -E "post-quantum|Accepted publickey" "$D/sshd.log" | sed 's/^/  /' || true
