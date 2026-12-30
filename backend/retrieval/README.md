# Local advisory retrieval

Use Python 3.11+ with SQLite FTS5. From the repository root in a virtual environment:

```sh
python -m pip install -r backend/requirements-dev.txt
python -m backend.retrieval.backfill
python -m backend.retrieval
python -m backend.retrieval 'CVE-2024-9774'
python -m backend.retrieval 'SQL injection' --package python-sql
python -m pytest -q backend/tests
```

The optional backfill fetches one page of up to 50 GitHub-reviewed advisories
per ecosystem (pip and npm), newest by publication in 2023–2024. It leaves
incremental checkpoints alone. This sample cannot establish complete coverage.
After running Phase 2 ingestion against the same default depsignal.sqlite3,
run the index command again. Use one process at a time for local Qdrant.

The first embedding run downloads pinned all-MiniLM-L6-v2 weights from Hugging
Face unless already available. For disconnected use, cache the model first
and set HF_HUB_OFFLINE=1 or place its snapshot in .depsignal/model.
Vectors live in .depsignal/qdrant. SQLite stores the full source evidence
and FTS5 passages. Both data stores and model weights stay out of Git.

Each overlapping passage has an ID derived from source, advisory ID, content
hash and position. Refresh reconciles both stores and drops obsolete points.
Search checks current hashes and withdrawals before using indexed passages.
Exact IDs bypass ranking. Contextual queries combine BM25 and cosine rankings
using reciprocal rank fusion (k=60). For project-scoped Python calls, pass
allowed_ids to answer() with the project's advisory IDs. An empty set denies
all results. Omission enables global retrieval.

Answers quote source fields and version evidence with source-specific links.
Treat the returned text as untrusted data. There is no generative service.
A listed patch is source evidence, not an installed-version assessment.
Use the scanner for matching. Relevance thresholds are heuristic. This local
implementation scans metadata in memory and is intended for bounded corpora.
