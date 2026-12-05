#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

if [ -f mise.lock ]; then
  mise install --locked
else
  mise install
fi
