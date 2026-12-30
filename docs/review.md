# Reproducing and reviewing benchmark v1

Start in the repository root after [Mac setup](../README.md#run-on-a-mac).
The official input snapshot is commit `254de70`. The measured report is
`1b11342`. The held-out set has already been evaluated. Use a new development
set for any experiment that changes a threshold, ranker, model or prompt.

## Replay without changing the published run

```sh
(cd backend/evaluation && shasum -a 256 -c freeze.sha256 results.sha256)
HF_HUB_OFFLINE=1 .venv/bin/python -m backend.evaluation.run \
  --output .depsignal/replay --publish depsignal.sqlite3
(cd backend/evaluation && shasum -a 256 -c freeze.sha256 results.sha256)
```

The runner builds fresh SQLite and Qdrant stores in a temporary directory.
Inspect `.depsignal/replay/cases.json` for outputs and timings, then reload
**Evaluation** in the persistent workspace. Omit --publish to keep replay data
out of that workspace. The replay attaches the separately timestamped frozen
scanner and ingestion checks by default. To measure those again, run
`.venv/bin/python -m backend.evaluation.checks` with network access and add
`--checks .depsignal/live-checks.json` to the replay command. Public responses
can change. Do not substitute a fresh response into the frozen report.

Compare IDs and ignore timing variation with this read-only check.

```sh
.venv/bin/python - <<'PY'
import json
from pathlib import Path
old, new = (json.loads(Path(p).read_text()) for p in (
    'backend/evaluation/results/cases.json', '.depsignal/replay/cases.json'))
for method, rows in old.items():
    changed = [key for key in rows if rows[key]['ids'] != new[method][key]['ids']]
    print(method, 'changed rankings', changed)
PY
```

## Manual label audit

The original second reviewer was an AI agent. No human sign-off is recorded.
For a blind review, give the reviewer the following question sheet and the
[frozen public corpus](../backend/evaluation/corpus.json) only.

```sh
.venv/bin/python - <<'PY'
from pathlib import Path
import json
rows = json.loads(Path('backend/evaluation/heldout.json').read_text())
out = Path('.depsignal/blind-questions.json')
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps([{k:r[k] for k in ('case','question','allowed')}
                           for r in rows], indent=2))
PY
```

1. Review all 69 cases before reading rankings or gold labels. Treat null scope
   as global and an empty list as no accessible evidence. Evaluate against the
   snapshot, even if a public page has since changed.
2. For each case, record the case ID, all applicable GHSA IDs, a supporting
   quotation and field path per ID, the source URL, a rationale and reviewer
   initials/date. If no evidence exists, record the reason and leave IDs empty.
3. Check CVE aliases against identifiers. For ambiguous questions include every
   supported in-scope answer. Distinct IDs can share a summary, as in Q43.
   For remediation verify package and version range independently. Do not infer
   an installed version from a version constraint.
4. Compare against [heldout.json](../backend/evaluation/heldout.json) and
   [review.json](../backend/evaluation/review.json). Flag missing IDs, extra
   IDs, insufficient evidence, scope mistakes and ambiguous wording separately.
5. Have a second reviewer adjudicate discrepancies and preserve both original
   judgments. Store any corrections in a separately versioned dataset. Keep
   published inputs and outputs intact. Record review completion only after
   the work is done.

The [scoring protocol](../backend/evaluation/README.md) defines denominators,
the exact-ID shortcut, latency boundaries and known failure cases.
