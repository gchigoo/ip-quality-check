#!/usr/bin/env bash
set -eu
ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

command -v jq >/dev/null 2>&1 || {
  printf 'jq is required to run fixture tests\n' >&2
  exit 1
}

cd "$ROOT_DIR"
exec bash tests/test-ip-quality.sh
