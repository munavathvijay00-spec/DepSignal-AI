#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
if [[ ! -x .venv/bin/python || ! -f frontend/dist/index.html ]]; then
    echo 'Run ./scripts/setup.sh first.' >&2
    exit 1
fi
(cd .depsignal/model && shasum -a 256 -c ../../scripts/model.sha256)
export HF_HUB_OFFLINE=1
exec .venv/bin/python -m scripts.local "$@"
