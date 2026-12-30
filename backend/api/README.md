# DepSignal local API

Use Python 3.11+ in a virtual environment at the repository root.

```sh
python -m pip install -r backend/requirements-dev.txt
python -m uvicorn backend.api.main:create_app --factory --host 127.0.0.1 --port 8000 --workers 1 --no-access-log
```

Open http://127.0.0.1:8000/docs for request and response schemas. Use a
single local process. SQLite and local Qdrant share the Phase 3 paths.
Startup reconciles the index and may download MiniLM on first use. Stop
the server before using standalone indexing commands. This is a trusted
single-user API. Project filtering does not provide user authentication.
Do not expose it to a network or other users.

1. POST /projects with `{"name":"demo"}`. Use the returned UUID as P.
2. POST /projects/P/manifest with multipart field file named requirements.txt
   or package-lock.json. Limits are 256 KiB per file, 272 KiB per request
   and 100 dependencies. Only parsed dependency data is saved.
3. POST /projects/P/scans. Package names and exact versions go to OSV.
   GET /projects/P/scans lists history. Append /S for scan S and findings.
   If index_ready is false, the scan was saved. POST /index/refresh to retry.
4. POST /projects/P/ask with `{"question":"CVE-2018-18074"}`.
   The latest scan of the current manifest supplies the allowlist.
   GET /advisories?q=term and GET /advisories/ID browse the public corpus.
5. POST /sync with `{"source":"github","ecosystem":"npm"}` or use osv and
   PyPI. GET /sync/health reports feed status. Requests run synchronously.
   Concurrent index operations return 409. For more than 500 feed records
   or 32 million serialized characters use the standalone ingestion worker.
   A null sync index means refresh failed. GET /evaluations returns stored
   reports and is empty before evaluation data exists.

Groq is disabled by default. To opt in, export both variables listed in
.env.example and set use_groq to true in an ask request. The provider receives
only public advisory IDs, summaries and excerpts. It selects verbatim evidence.
The server validates each quote against its cited record and supplies URLs.
Missing configuration, provider errors and invalid claims fall back to local
evidence. No model determines installed-version status. Render text as untrusted.

```sh
python -m pytest -q backend/tests
python -m pytest -q backend/tests/live_*.py
```
