#!/usr/bin/env bash
# Lab 8.5: post-quantum SSH with OpenSSH 10.6.
#
# 1. The key exchange Harbor Ledger's sshd offers now that the pin is gone (sshd -T prints the effective config).
# 2. Hybrid post-quantum host and user keys: ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519), enabled in OpenSSH 10.6.
#    A second sshd on 127.0.0.1:2223 uses them for one connection. Harbor Ledger itself keeps its ed25519 keys.
set -euo pipefail
cd "$(dirname "$0")/../../.."

D=/tmp/harbor-ssh-pq
rm -rf "$D" && mkdir -p "$D"
id harbor-admin >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --password '*' harbor-admin
SSHD="$(command -v sshd)"

echo "== 1. Key exchange: what Harbor Ledger's sshd offers now"
echo "\$ sshd -T -f ssh/sshd_config | grep kexalgorithms"
# sshd -T needs the host key to exist; make a throwaway one at the configured path.
mkdir -p /tmp/harbor-ssh
# (Since section 13 that is the ssh-mldsa44-ed25519 host key: the type comes from the file name.)
for k in $(awk '/^HostKey /{print $2}' ssh/sshd_config); do
  t="$(basename "$k" | sed -E 's/^ssh_host_(.*)_key$/\1/; s/_/-/')"
  [ -f "$k" ] || ssh-keygen -q -t "$t" -N '' -f "$k"
done
"$SSHD" -T -f ssh/sshd_config | grep -i '^kexalgorithms' | sed 's/ /\n/; s/,/\n/g' | sed '2,$s/^/  /'

echo
echo "== 2. Hybrid post-quantum keys: ssh-mldsa44-ed25519"
echo "\$ ssh -Q key | grep mldsa"
ssh -Q key | grep mldsa
echo "\$ ssh-keygen -t mldsa44-ed25519"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "harbor-ledger host key (pq)" -f "$D/ssh_host_mldsa44_ed25519_key"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "ben.okafor@harborledger.example (pq)" -f "$D/admin_mldsa44_ed25519"
ssh-keygen -q -t ed25519 -N '' -f "$D/compare_ed25519"
cp "$D/admin_mldsa44_ed25519.pub" "$D/authorized_keys"
ssh-keygen -l -f "$D/ssh_host_mldsa44_ed25519_key.pub"
ssh-keygen -l -f "$D/admin_mldsa44_ed25519.pub"
echo
echo "Public key file sizes (OpenSSH format, base64):"
printf "  %-30s %5s bytes\n" "ed25519" "$(wc -c < "$D/compare_ed25519.pub")"
printf "  %-30s %5s bytes\n" "mldsa44-ed25519" "$(wc -c < "$D/admin_mldsa44_ed25519.pub")"

cat > "$D/sshd_config" <<CONF
Port 2223
ListenAddress 127.0.0.1
HostKey $D/ssh_host_mldsa44_ed25519_key
PidFile $D/sshd.pid
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers harbor-admin
AuthorizedKeysFile $D/authorized_keys
StrictModes no
LogLevel VERBOSE
CONF

echo
echo "== 3. Connect with the hybrid keys (a second sshd on port 2223)"
"$SSHD" -t -f "$D/sshd_config"
"$SSHD" -f "$D/sshd_config" -E "$D/sshd.log"
trap 'kill "$(cat $D/sshd.pid)" 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ -s "$D/sshd.pid" ] && break; sleep 0.1; done
echo "\$ ssh -p 2223 -i admin_mldsa44_ed25519 harbor-admin@127.0.0.1 'echo connected as \$(whoami)'"
ssh -v -p 2223 -i "$D/admin_mldsa44_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$D/known_hosts" \
  -o StrictHostKeyChecking=accept-new -o HostKeyAlgorithms=ssh-mldsa44-ed25519 \
  harbor-admin@127.0.0.1 'echo connected as $(whoami)' 2> "$D/ssh-client.log"
echo
echo "What the client saw (from ssh -v):"
grep -E "kex: algorithm|kex: host key algorithm|Server host key|Authenticated to|post-quantum" "$D/ssh-client.log" | sed 's/^/  /' || true
echo
echo "What the server logged:"
grep -E "post-quantum|Accepted publickey" "$D/sshd.log" | sed 's/^/  /' || true
