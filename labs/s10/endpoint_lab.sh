#!/usr/bin/env bash
# Lab 10.3 (make lab-10.3): scan Harbor Ledger's endpoints and its certificate and key files.
#
# Runs on your machine and starts Harbor Ledger (harbor serve) in a container on a private Docker network, pq-s10,
# reachable as api.harborledger.example. Then:
#   1. the scanner image (post-quantum-lab:2) scans the public API from the network
#   2. the scanner image scans the internal payments service (mTLS) from inside the API's network namespace
#   3. CBOMkit-theia scans the certificate and key files in state/pki and state/keys
# Everything is removed at the end. Reports: state/scan/.
set -euo pipefail
cd "$(dirname "$0")/../.."
IMAGE="${IMAGE:-post-quantum-lab:1}"
IMAGE_S10="${IMAGE_S10:-post-quantum-lab:2}"
THEIA="${THEIA:-ghcr.io/cbomkit/cbomkit-theia:1.1.2}"
NET=pq-s10
RUN=(docker run --rm -v "$PWD":/lab -w /lab)

cleanup() { docker rm -f pq-s10-api >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
"${RUN[@]}" "$IMAGE" bin/harbor setup >/dev/null
mkdir -p state/scan
docker network create "$NET" >/dev/null
docker run -d --name pq-s10-api --network "$NET" --network-alias api.harborledger.example \
  -v "$PWD":/lab -w /lab "$IMAGE" bin/harbor serve >/dev/null
sleep 3

"${RUN[@]}" --network "$NET" "$IMAGE_S10" bash labs/s10/scan_endpoints.sh api
"${RUN[@]}" --network container:pq-s10-api "$IMAGE_S10" bash labs/s10/scan_endpoints.sh payments
PAYMENTS_REPORT=state/scan/sslyze-payments.json
[ -f state/scan/probe-payments.json ] && PAYMENTS_REPORT=state/scan/probe-payments.json   # section 13: ML-DSA mTLS
"${RUN[@]}" "$IMAGE_S10" python3 labs/s10/read_sslyze.py --save state/scan/endpoints.json state/scan/sslyze-api.json "$PAYMENTS_REPORT"

echo
echo "======== Certificate and key files: CBOMkit-theia ($THEIA)"
echo "\$ cbomkit-theia dir state/   (state/pki and state/keys)"
docker run --rm -v "$PWD/state/pki":/scan/pki:ro -v "$PWD/state/keys":/scan/keys:ro "$THEIA" dir /scan \
  > state/scan/theia.cdx.json 2> state/scan/theia.log
"${RUN[@]}" "$IMAGE_S10" python3 labs/s10/read_theia.py state/scan/theia.cdx.json
