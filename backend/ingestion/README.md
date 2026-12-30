# Local advisory sync

From the repository root, install dependencies and run the worker with Python 3.11+.

```sh
python -m pip install -r backend/requirements-dev.txt
python -m backend.ingestion --ecosystem PyPI --db depsignal.sqlite3
python -m backend.ingestion --status
python -m backend.ingestion --interval 3600
python -m pytest -q backend/tests
python -m pytest -q backend/tests/live_osv.py
```

The default runs once for PyPI and npm. Each new feed starts with the last 24 hours.
Use an ISO UTC timestamp such as `--since 2026-01-01T00:00:00Z` on a new database
for a longer initial window. Large backfills can take substantial time and memory.
Use one worker per database. The interval is in seconds after each cycle.
Status reads SQLite only. A failed, missing or older-than-24-hour sync is stale
(two intervals when configured).

[OSV](https://google.github.io/osv.dev/data/) supplies a descending modification
index and individual JSON files. [GitHub](https://docs.github.com/en/rest/security-advisories/global-advisories)
supplies reviewed global advisories via cursor pagination. Public requests use no credentials.
Each feed replays its checkpoint timestamp to include ties. Failed batches preserve
the previous checkpoint and retry on the next run. Long rate-limit waits over
60 seconds fail the current feed. Use a fresh database to backfill late records
older than the checkpoint.

The records table retains each source's JSON, SHA-256, version evidence and withdrawal
timestamp. The advisories view groups connected IDs and aliases under the lexicographically
first ID, which can change with corrected aliases. A group is withdrawn when every
source record is withdrawn. Filter individual evidence with `withdrawn IS NULL`.
No embeddings are generated in Phase 2.
