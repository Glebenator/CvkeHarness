#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec docker build --pull=false --progress=plain -t cvkeharness-recovery-vm:alpine323 "${script_dir}/../e2e/labvm"
