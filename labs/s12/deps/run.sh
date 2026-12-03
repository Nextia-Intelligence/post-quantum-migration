#!/usr/bin/env bash
# Lab 12.2: record the versions and post-quantum capabilities Harbor Ledger depends on, and fail when one is too old.
#
# Runs on your machine (it starts containers, so it needs Docker). The same check, scripts/deps_check.py with
# config/crypto-deps.toml, runs twice:
# 1. In the lab image: everything Harbor Ledger needs is there. PASS, and the record in state/deps.json.
# 2. In the official Python image on Debian 12 (bookworm), the base image an older Dockerfile might still use
#    (lab 9.6): what fails, and why. Your folder is mounted read-only there, and its record goes to /tmp.
# In CI, run `make deps-check` in the image you ship, on every build and when the base image changes.
set -euo pipefail
cd "$(dirname "$0")/../../.."

IMAGE="${IMAGE:-post-quantum-lab:1}"
OLD="python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"

echo "== 1. The lab image ($IMAGE)"
echo "\$ python3 scripts/deps_check.py"
docker run --rm -v "$PWD":/lab -w /lab "$IMAGE" python3 scripts/deps_check.py | sed 's/^/  /'
echo "\$ the record in state/deps.json   (first entry, five of its fields)"
docker run --rm -v "$PWD":/lab -w /lab "$IMAGE" python3 -c \
  'import json; r = json.load(open("state/deps.json"))[0]; print(json.dumps({k: r[k] for k in ("name", "version", "min", "needs", "problems")}, indent=2))' \
  | sed 's/^/  /'

echo
echo "== 2. python:3.12-slim-bookworm (Debian 12)"
echo "\$ python3 scripts/deps_check.py --record /tmp/deps.json"
set +e
docker run --rm -v "$PWD":/lab:ro -w /lab "$OLD" python3 scripts/deps_check.py --record /tmp/deps.json | sed 's/^/  /'
code=${PIPESTATUS[0]}
set -e
echo "exit code: $code"
