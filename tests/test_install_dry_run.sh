#!/usr/bin/env bash
# Dry-run smoke tests: help works, panel-url plan prints, nothing changes.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

"$ROOT/install.sh" --help | grep -q "Só os monitores"
"$ROOT/install.sh" --dry-run --panel-url http://127.0.0.1:8080 \
  --listen-ip 127.0.0.1 --listen-port 18099 | grep -q "dry-run"
"$ROOT/uninstall.sh" --help | grep -q "restaura"
echo "dry-run OK"
