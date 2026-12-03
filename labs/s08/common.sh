# Shared by the section 8 labs. Source it from a lab script after `cd` to the repo root.
export PATH="$PWD/bin:$PATH"
STATE="${HARBOR_STATE:-state}"
HOST=api.harborledger.example
CA="$STATE/pki/api-ca.crt"
CURL_TLS=(--cacert "$CA" --resolve "$HOST:8443:127.0.0.1")
PIDS=()
cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

# Start Harbor Ledger (API on 8443, payments on 9443) and wait until the API answers.
start_harbor() {
  harbor setup >/dev/null
  harbor serve > "$1" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 50); do
    curl -s -o /dev/null "${CURL_TLS[@]}" "https://$HOST:8443/health" && return 0
    sleep 0.1
  done
  echo "Harbor Ledger did not start; see $1" >&2
  return 1
}

# openssl s_client -brief, keeping the lines about the handshake.
s_client() {
  local port=$1; shift
  echo | openssl s_client -connect "127.0.0.1:$port" -servername "$HOST" -CAfile "$CA" -brief "$@" 2>&1 \
    | grep -E "^(Protocol version|Ciphersuite|Negotiated TLS1.3 group|Peer Temp Key):|alert|error" \
    | sed -E 's/^[0-9A-F]+:error:[0-9A-F]+:SSL routines:[a-z0-9_]+:/error: /; s/:ssl\/.*//' | sed 's/^/  /'
}

# Record loopback traffic on one port while a command runs: capture FILE PORT -- command...
capture() {
  local file=$1 port=$2; shift 3
  tcpdump -i "${CAPTURE_IFACE:-lo}" -U -w "$file" "tcp port $port" 2>"$file.log" &
  local tcpdump=$!
  sleep 1
  "$@"
  sleep 2  # let tcpdump write out what it has received before we stop it
  kill -INT "$tcpdump"; wait "$tcpdump" 2>/dev/null || true
}

# The TLS handshake packets of a capture, one line each (tshark's Info column): tls_packets CAPTURE [KEYLOG]
tls_packets() {
  tshark -r "$1" ${2:+-o "tls.keylog_file:$2"} -Y "tls.handshake.type" \
    -T fields -e frame.number -e _ws.col.Protocol -e frame.len -e _ws.col.Info 2>/dev/null \
    | awk -F'\t' '{ printf "  %3s  %-8s %5s  %s\n", $1, $2, $3, $4 }'
}
