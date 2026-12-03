#!/usr/bin/env bash
# Lab 10.3, part 1: scan Harbor Ledger's TLS endpoints with sslyze, testssl.sh and nmap.
#
#   bash labs/s10/scan_endpoints.sh api        the public API, api.harborledger.example:8443, from another machine
#                                              on the network (make lab-10.3 runs this on the Docker network pq-s10)
#   bash labs/s10/scan_endpoints.sh payments   the internal payments service, payments.internal.harborledger.example:9443.
#                                              It listens on 127.0.0.1 and requires a client certificate (mTLS), so
#                                              make lab-10.3 runs this inside the API's network namespace, with the
#                                              API's client certificate, as an internal scanner would.
# Runs inside the scanner image (post-quantum-lab:2). Output: the summaries below; full reports in state/scan/.
set -euo pipefail
cd "$(dirname "$0")/../.."
STATE="${HARBOR_STATE:-state}"
OUT="$STATE/scan"
mkdir -p "$OUT"

case "${1:-api}" in
  api)
    NAME=api; HOST=api.harborledger.example; PORT=8443; CA="$STATE/pki/api-ca.crt"
    IP=$(getent hosts "$HOST" | awk '{print $1}')
    SSLYZE_TLS=(); TESTSSL_TLS=(); NMAP_TARGET="$HOST" ;;
  payments)
    NAME=payments; HOST=payments.internal.harborledger.example; PORT=9443; CA="$STATE/pki/internal-ca.crt"; IP=127.0.0.1
    cat "$STATE/pki/api-client.crt" "$STATE/pki/api-client.key" > /tmp/client.pem
    SSLYZE_TLS=(--cert "$STATE/pki/api-client.crt" --key "$STATE/pki/api-client.key" --keyform PEM)
    TESTSSL_TLS=(--mtls /tmp/client.pem); NMAP_TARGET=127.0.0.1 ;;
  *) echo "usage: $0 api|payments" >&2; exit 2 ;;
esac

echo "======== $HOST:$PORT ($IP)"
echo
rm -f "$OUT/sslyze-$NAME.json" "$OUT/probe-$NAME.json"
if [ "$NAME" = payments ] && openssl x509 -in "$STATE/pki/api-client.crt" -noout -text | grep -q "Public Key Algorithm: ML-DSA"; then
  # Since section 13 the internal chain is ML-DSA-65. sslyze 7.0.0 loads a client certificate with its nassl client,
  # built on OpenSSL 1.1.1, which has no ML-DSA: it stops before it scans. OpenSSL 3.5's s_client can do it.
  echo "\$ sslyze ... --cert api-client.crt ...   -> cannot load an ML-DSA client certificate (nassl: OpenSSL 1.1.1)"
  echo "\$ python3 labs/s10/probe_tls.py $HOST:$PORT   (the same questions, with openssl s_client)"
  python3 labs/s10/probe_tls.py --save "$OUT/probe-$NAME.json" "$HOST" "$PORT" "$IP" "$CA" \
    "$STATE/pki/api-client.crt" "$STATE/pki/api-client.key"
else
  echo "\$ sslyze --supported_groups --tlsv1_3 --certinfo $HOST:$PORT"
  PYTHONWARNINGS=ignore sslyze --quiet --supported_groups --tlsv1_2 --tlsv1_3 --certinfo --certinfo_ca_file "$CA" \
    "${SSLYZE_TLS[@]}" --json_out "$OUT/sslyze-$NAME.json" "$HOST:$PORT{$IP}" >/dev/null
  python3 labs/s10/read_sslyze.py "$OUT/sslyze-$NAME.json"
fi
echo
echo "\$ testssl.sh -f $HOST:$PORT"
testssl.sh --quiet --color 0 --warnings off --openssl /opt/openssl/bin/openssl "${TESTSSL_TLS[@]}" --ip "$IP" -f "$HOST:$PORT" \
  > "$OUT/testssl-$NAME.txt" 2>&1 || true
grep -E "^ (KEMs offered|Elliptic curves offered|Finite field group|TLS 1\.3 sig_algs)" "$OUT/testssl-$NAME.txt" \
  | sed -E 's/[[:space:]]+$//; s/^ /  /' || echo "  (no group lines; full report: $OUT/testssl-$NAME.txt)"
echo
echo "\$ nmap -p $PORT --script ssl-enum-ciphers $NMAP_TARGET"
nmap -Pn -p "$PORT" --script ssl-enum-ciphers "$NMAP_TARGET" > "$OUT/nmap-$NAME.txt" 2>&1 || true
grep -E "TLS_AKE|least strength" "$OUT/nmap-$NAME.txt" | sed 's/^|/  |/' || true
echo
