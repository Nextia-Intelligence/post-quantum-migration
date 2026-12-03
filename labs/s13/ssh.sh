#!/usr/bin/env bash
# Capstone, backlog item 4 (ssh-ed25519-keys): move the admin SSH host and user keys to ssh-mldsa44-ed25519
# (ML-DSA-44 + Ed25519, OpenSSH 10.6), with the host key phases of lecture 11.4.
#
# Phase 1, before: the s12 sshd_config (ed25519 host key, ed25519 user keys). The admin's known_hosts has the old key.
# Phase 2, both: both host keys (UpdateHostKeys teaches the client the new one); both user key types accepted, and
#          the admin adds a new ssh-mldsa44-ed25519 user key and logs in with it.
# Phase 3, after: exactly ssh/sshd_config as it is now: the new host key only, new user keys only.
# The configurations are made from ssh/sshd_config, in /tmp/harbor-ssh-s13.
set -euo pipefail
cd "$(dirname "$0")/../.."

D=/tmp/harbor-ssh-s13
rm -rf "$D" && mkdir -p "$D"
id harbor-admin >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --password '*' harbor-admin
SSHD="$(command -v sshd)"
ssh-keygen -q -t ed25519 -N '' -C "harbor-ledger host key" -f "$D/ssh_host_ed25519_key"
ssh-keygen -q -t ed25519 -N '' -C "ben.okafor@harborledger.example" -f "$D/admin_ed25519"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "harbor-ledger host key" -f "$D/ssh_host_mldsa44_ed25519_key"
cp "$D/admin_ed25519.pub" "$D/authorized_keys"

# ssh/sshd_config with this lab's paths and port; phases 1 and 2 swap the key lines, phase 3 keeps them.
here() { sed -e "s#/tmp/harbor-ssh/#$D/#g" -e 's/^Port 2222/Port 2225/' ssh/sshd_config; }
keys() { here | sed -e '/^HostKey /d' -e '/^HostKeyAlgorithms /d' -e '/^PubkeyAcceptedAlgorithms /d'; }
{ keys; echo "HostKey $D/ssh_host_ed25519_key"; echo "HostKeyAlgorithms ssh-ed25519"
  echo "PubkeyAcceptedAlgorithms ssh-ed25519"; } > "$D/sshd_1_before"
{ keys; echo "HostKey $D/ssh_host_ed25519_key"; echo "HostKey $D/ssh_host_mldsa44_ed25519_key"
  echo "HostKeyAlgorithms ssh-ed25519,ssh-mldsa44-ed25519"
  echo "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-mldsa44-ed25519"; } > "$D/sshd_2_both"
here > "$D/sshd_3_after"

start() { "$SSHD" -t -f "$D/sshd_$1"; "$SSHD" -f "$D/sshd_$1" -E "$D/sshd_$1.log"
          for _ in $(seq 50); do [ -s "$D/sshd.pid" ] && break; sleep 0.1; done; }
stop() { kill "$(cat "$D/sshd.pid")"; rm -f "$D/sshd.pid"; sleep 0.3; }
connect() {  # phase, user key file, label
  local from=$(($(wc -l < "$D/sshd_$1.log") + 1))
  echo "\$ ssh -i $(basename "$2") harbor-admin@admin-host   ($3)"
  ssh -v -p 2225 -i "$2" -o IdentitiesOnly=yes -o UserKnownHostsFile="$D/known_hosts" -o StrictHostKeyChecking=yes \
    -o UpdateHostKeys=yes harbor-admin@127.0.0.1 'echo "  connected as $(whoami)"' 2> "$D/client.log" || echo "  ssh failed"
  grep -E "kex: algorithm|kex: host key algorithm|Learned new hostkey|Removed .* key|Permission denied|Host key verification failed" "$D/client.log" \
    | sed -e 's/^debug1: //' -e "s#$D/##g" -e 's/^/  /' || true
  sleep 0.2
  tail -n +"$from" "$D/sshd_$1.log" | grep -E "Accepted publickey|not in PubkeyAcceptedAlgorithms" \
    | sed -E 's/ port [0-9]+//; s/(SHA256:.{12}).*/\1…/; s/^userauth_pubkey: //; s/ \[preauth\]//; s/^/  sshd: /' || true
}
show() { grep -E "^(HostKey|HostKeyAlgorithms|PubkeyAcceptedAlgorithms) " "$D/sshd_$1" | sed "s#$D/##; s/^/  sshd_config: /"; }

echo "-- Phase 1, before: ed25519 host and user keys (the admin accepted the host key long ago)"
show 1_before
start 1_before
ssh -p 2225 -i "$D/admin_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$D/known_hosts" \
  -o StrictHostKeyChecking=accept-new harbor-admin@127.0.0.1 true 2>/dev/null
connect 1_before "$D/admin_ed25519" "old user key"
stop
echo "  known_hosts: $(awk '{print $2}' "$D/known_hosts" | paste -sd' ' -)"

echo
echo "-- Phase 2, both: two host keys, both user key types"
show 2_both
echo "\$ ssh-keygen -t mldsa44-ed25519 -f admin_mldsa44_ed25519   (the admin's new key, added to authorized_keys)"
ssh-keygen -q -t mldsa44-ed25519 -N '' -C "ben.okafor@harborledger.example" -f "$D/admin_mldsa44_ed25519"
cat "$D/admin_mldsa44_ed25519.pub" >> "$D/authorized_keys"
start 2_both
connect 2_both "$D/admin_ed25519" "old user key"
connect 2_both "$D/admin_mldsa44_ed25519" "new user key"
stop
echo "  known_hosts: $(awk '{print $2}' "$D/known_hosts" | paste -sd' ' -)"

echo
echo "-- Phase 3, after: ssh/sshd_config as it is now"
show 3_after
start 3_after
connect 3_after "$D/admin_mldsa44_ed25519" "new user key"
connect 3_after "$D/admin_ed25519" "old user key"
stop
echo "  known_hosts: $(awk '{print $2}' "$D/known_hosts" | paste -sd' ' -)"
