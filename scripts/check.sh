#!/usr/bin/env bash
# Run all unit tests and the end-to-end acceptance harness.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== unit tests =="
python3 -m unittest discover -s tests

echo
echo "== end-to-end acceptance =="
python3 scripts/acceptance.py
