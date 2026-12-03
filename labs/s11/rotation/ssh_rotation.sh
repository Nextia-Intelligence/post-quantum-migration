#!/usr/bin/env bash
# Lab 11.4, part 4: rotate Harbor Ledger's SSH host key from ed25519 to ssh-mldsa44-ed25519, without a
# "REMOTE HOST IDENTIFICATION HAS CHANGED" warning for the admins.
#
# OpenSSH does the overlap itself: a server can have several HostKey lines, and after login it tells the client all
# of them (the hostkeys@openssh.com extension). A client with UpdateHostKeys learns the new key into known_hosts.
# Phase 1: old key only (the admin's known_hosts has the ed25519 key).
# Phase 2: both keys. The client still uses ed25519, and learns the new key.
# Phase 3: new key only. The client connects with StrictHostKeyChecking=yes, and drops the old key.
#          An admin who did not log in during phase 2 never learned the new key: their connection fails.
# The configurations are made from ssh/sshd_config, in /tmp/harbor-ssh-rot.
set -euo pipefail
cd "$(dirname "$0")/../../.."

D=/tmp/harbor-ssh-rot
rm -rf "$D" && mkdir -p "$D"
id harbor-admin >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --password '*' harbor-admin
SSHD="$(command -v sshd)"
ssh-keygen -q -t ed25519 -N '' -C "harbor-ledger host key" -f "$D/ssh_host_ed25519_key"
ssh-keygen -q -t ed25519 -N '' -C "ben.okafor@harborledger.example" -f "$D/admin_ed25519"
cp "$D/admin_ed25519.pub" "$D/authorized_keys"

echo "== 4. Rotate the SSH host key: ed25519 -> ssh-mldsa44-ed25519"
echo "\$ ssh-keygen -t mldsa44-ed25519 -f ssh_host_mldsa44_ed25519_key"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "harbor-ledger host key (pq)" -f "$D/ssh_host_mldsa44_ed25519_key"

# Harbor Ledger's sshd_config, with the paths and port of this lab; then the host key lines of each phase.
# (Since section 13 ssh/sshd_config accepts only ssh-mldsa44-ed25519 user keys; this lab's admin key is ed25519.)
base() { sed -e "s#/tmp/harbor-ssh/#$D/#g" -e 's/^Port 2222/Port 2224/' -e '/^HostKey /d' -e '/^HostKeyAlgorithms /d' \
  -e '/^PubkeyAcceptedAlgorithms /d' ssh/sshd_config; }
{ base; echo "HostKey $D/ssh_host_ed25519_key"; echo "HostKeyAlgorithms ssh-ed25519"; } > "$D/sshd_1_old"
{ base; echo "HostKey $D/ssh_host_ed25519_key"; echo "HostKey $D/ssh_host_mldsa44_ed25519_key"
  echo "HostKeyAlgorithms ssh-ed25519,ssh-mldsa44-ed25519"; } > "$D/sshd_2_both"
{ base; echo "HostKey $D/ssh_host_mldsa44_ed25519_key"; echo "HostKeyAlgorithms ssh-mldsa44-ed25519"; } > "$D/sshd_3_new"

connect() {  # phase name, StrictHostKeyChecking [, known_hosts file]
  local KH="${3:-$D/known_hosts}"
  "$SSHD" -t -f "$D/sshd_$1"
  "$SSHD" -f "$D/sshd_$1" -E "$D/sshd_$1.log"
  for _ in $(seq 50); do [ -s "$D/sshd.pid" ] && break; sleep 0.1; done
  ssh -v -p 2224 -i "$D/admin_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$KH" \
    -o StrictHostKeyChecking="$2" -o UpdateHostKeys=yes harbor-admin@127.0.0.1 'echo "  connected as $(whoami)"' \
    2> "$D/client_$1.log" || echo "  ssh failed"
  grep -E "kex: host key algorithm|Learned new hostkey|Adding new key|Removed .* key|IDENTIFICATION HAS CHANGED|host key for .* is known|Host key verification failed" "$D/client_$1.log" \
    | sed -e 's/^debug1: //' -e "s#$D/##g" -e 's/^/  /' || true
  kill "$(cat "$D/sshd.pid")"; rm -f "$D/sshd.pid"; sleep 0.3
  echo "  known_hosts now has: $(awk '{print $2}' "$KH" | paste -sd' ' -)"
}

echo
echo "-- Phase 1: the old key only (first connection: the admin accepts the ed25519 key)"
grep -E "^HostKey" "$D/sshd_1_old" | sed "s#$D/##; s/^/  sshd_config: /"
connect 1_old accept-new
cp "$D/known_hosts" "$D/known_hosts.away"   # a second admin, who will not log in during phase 2
echo
echo "-- Phase 2: both keys on the server"
grep -E "^HostKey" "$D/sshd_2_both" | sed "s#$D/##; s/^/  sshd_config: /"
connect 2_both yes
echo
echo "-- Phase 3: the new key only (StrictHostKeyChecking=yes: no prompt, no warning)"
grep -E "^HostKey" "$D/sshd_3_new" | sed "s#$D/##; s/^/  sshd_config: /"
connect 3_new yes

echo
echo "-- Phase 3, for an admin who did not log in during phase 2 (their known_hosts has only the old key)"
connect 3_new yes "$D/known_hosts.away"
