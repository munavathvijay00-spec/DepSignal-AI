#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import sys; assert sys.version_info[:2] == (3,14), "Use Python 3.14 (set PYTHON=python3.14)"'
node -e 'if (parseInt(process.versions.node)<24) throw Error("Use Node 24 or later")'
"$PYTHON" -m venv .venv
.venv/bin/python -c 'import sqlite3,sys; assert sys.version_info[:2]==(3,14); sqlite3.connect(":memory:").execute("create virtual table test using fts5(body)")'
.venv/bin/python -m pip install --no-cache-dir -c backend/mac-py314.lock -r backend/requirements-dev.txt
.venv/bin/python -m pip check
(cd frontend && npm ci --no-audit --no-fund && npm run build)
mkdir -p .depsignal/model/1_Pooling
revision=$(.venv/bin/python -c 'from backend.retrieval.index import REVISION; print(REVISION)')
while read -r digest file; do
    target=".depsignal/model/$file"
    if [[ ! -f "$target" ]]; then
        curl -fLsS --retry 3 "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/$revision/$file" -o "$target.part"
        echo "$digest  $target.part" | shasum -a 256 -c -
        mv "$target.part" "$target"
    fi
done < scripts/model.sha256
(cd .depsignal/model && shasum -a 256 -c ../../scripts/model.sha256)
HF_HUB_OFFLINE=1 .venv/bin/python -c 'from backend.retrieval.index import load_model; assert load_model().encode(["local check"]).shape == (1,384)'
echo "Ready. Run ./scripts/start.sh"
