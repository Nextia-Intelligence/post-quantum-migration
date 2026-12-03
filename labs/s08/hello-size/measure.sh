#!/usr/bin/env bash
# Lab 8.4: how big is the Client Hello with a hybrid key share, and does it still fit in one TCP segment?
#
# 1. Four handshakes with Harbor Ledger, recorded with tcpdump: the Client Hello sizes, and how many TCP segments
#    each one needs on a path with a 1500-byte MTU (Ethernet, most of the internet).
# 2. The split test: the Client Hello sent in two writes with a pause. A correct server still completes.
set -euo pipefail
cd "$(dirname "$0")/../../.."
source labs/s08/common.sh
OUT="$STATE/s08"
mkdir -p "$OUT"
export PYTHONPATH="$PWD/src"
start_harbor "$OUT/server-8.4.log"

echo "== 1. Four clients, four handshakes"
capture "$OUT/hello.pcap" 8443 -- python3 labs/s08/hello-size/clients.py handshakes 8443
echo
echo "== The Client Hellos in the capture"
python3 labs/s08/hello-size/hello_sizes.py "$OUT/hello.pcap"

echo
echo "== 2. The split Client Hello test (https://tldr.fail)"
python3 labs/s08/hello-size/clients.py split 8443
echo
echo "Capture: $OUT/hello.pcap"
