# DepSignal AI

**Which dependencies are affected, what evidence supports a fix, and what remains unknown?**

A package name can match dozens of advisories across different release lines. A range in a manifest may not even identify the version in use. DepSignal checks exact PyPI and npm versions with OSV, records what the scanner found, and answers questions from public advisories linked to that project's latest scan.

[Run the demo](#run-on-a-mac) · [Mobile screenshot](docs/images/mobile.png) · [Architecture](#architecture) · [Benchmark](#measured-retrieval-results) · [Interview guide](docs/interview.md) · [API](backend/api/README.md)

![Dashboard showing a real test scan, severity bands and the last synchronized GitHub advisories](docs/images/dashboard.png)

*Browser verification workspace with public data. Severity counts include distinct advisory IDs that can describe the same issue. The figures are a snapshot.*

## Run on a Mac

Use an Apple silicon Mac with macOS 14 or later, Python 3.14 with SQLite FTS5, Node.js 24 or later, npm and Git. Allow several GB for dependencies. Chrome is needed for the browser test. The first setup downloads dependencies and pinned MiniLM files. No Docker, database server, cloud account or API key is required.

```sh
git clone https://github.com/munavathvijay00-spec/DepSignal-AI.git
cd DepSignal-AI
PYTHON=python3.14 ./scripts/setup.sh
./scripts/start.sh --demo
```

If your Python 3.14 executable is named `python3`, omit the PYTHON override. Setup creates `.venv`, checks Python dependencies, runs `npm ci`, builds the dashboard, verifies the model checksums and tests a 384-dimensional embedding.

Wait for startup to finish. Open [the dashboard](http://127.0.0.1:4173) or [FastAPI docs](http://127.0.0.1:8000/docs). Stop both with **Ctrl+C**. The demo uses a temporary SQLite database and Qdrant index and disables Groq. It imports the frozen evaluation report, scans three public examples and requests a GitHub PyPI sync. It needs internet access for the public feeds.

For your own persistent workspace run **`./scripts/start.sh`** without flags. It starts with no projects on a fresh checkout. SQLite creates `depsignal.sqlite3`, the local Qdrant client opens `.depsignal/qdrant/`, and model files stay under `.depsignal/model/`. Use one process per index. Stop the app before running the separate indexing CLI.

## Demo · trace one advisory through three manifests

The [sample manifests](demo/) are **scan input only. Never install them**. The demo submits them through the FastAPI app. To perform the same steps manually, create one project per file under Projects, import the file and click **Run scan**.

| Project | Manifest | Expected for [CVE-2018-18074](https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg) |
| --- | --- | --- |
| Demo · vulnerable | [requests==2.19.0](demo/vulnerable/requirements.txt) | Affected. Inspect the fix boundary at 2.20.0. |
| Demo · patched | [requests==2.20.0](demo/patched/requirements.txt) | The target advisory drops out. Other advisories may still apply. |
| Demo · unknown | [requests>=2](demo/unknown/requirements.txt) | No installed version established. No exact-version lookup. |

1. Open **Vulnerabilities**, select the vulnerable project and inspect `GHSA-x84v-xcm2-53pg`. Compare the fix with its source range.
2. In **AI analyst**, select that project and ask `CVE-2018-18074`. Open the source citation. Try `requests authorization header redirect` to exercise hybrid retrieval instead of exact lookup.
3. Ask for the same ID in the patched and unknown projects. The expected response is **Insufficient evidence**. An abstention does not certify a dependency as safe.
4. In **Live intelligence**, check last success and refresh GitHub PyPI. Pending feeds have never synced. A stale or failed feed needs attention. Checkpoint replay can see records without changing them. Public data and rate limits vary.
5. In **Evaluation**, switch from all questions to semantic and ambiguous slices. The report is historical and independent of the demo scan.

| Advisory evidence | Project-scoped Q&A |
| --- | --- |
| [![Version ranges and source links](docs/images/advisory.png)](docs/images/advisory.png) | [![Evidence-only fallback and OSV citation](docs/images/analyst.png)](docs/images/analyst.png) |

## Architecture

```mermaid
flowchart TD
    UI[React dashboard] -->|loopback proxy| API[FastAPI]
    API -->|parsed manifest| S[Version scanner]
    S -->|package and exact version| OSV[OSV query API]
    OSV -->|matching records| S
    S -->|findings and public evidence| DB[(SQLite)]
    G[GitHub global advisories] --> I[Incremental sync]
    O[OSV modification index] --> I
    API -->|manual refresh| I
    I -->|upsert and regroup aliases| DB
    DB -->|active changed passages| F[SQLite FTS5]
    DB -->|active changed passages| M[MiniLM on CPU]
    M --> Q[(Qdrant local)]
    API -->|question and latest scan scope| R[Scoped retrieval]
    DB -->|exact IDs and aliases| R
    F -->|BM25| R
    Q -->|cosine similarity| R
    R -->|ranked evidence| A[Local evidence renderer]
    A -.->|optional public excerpts| L[Groq extractive selection]
    L -.-> V[Validate ID and verbatim quote]
    A -->|citations or abstention| UI
    V -->|validated selection or local fallback| UI
```

**Data flow and storage**

- **Scan.** Python requirements pins use PEP 440 normalization. npm lockfiles v2/v3 provide resolved entries. OSV determines matches. The scanner checks range events with ecosystem-specific version ordering before suggesting a fix. Uploads are limited to 256 KiB and 100 dependency entries.
- **Sync.** Each source and ecosystem has a checkpoint. A successful transaction stores timestamps, affected versions, references, aliases and content hashes. Failed batches preserve the previous checkpoint. The [worker](backend/ingestion/README.md) supports interval runs. The dashboard syncs on request.
- **Index.** The indexer reconciles active records with content-addressed passage IDs. Changed passages are embedded locally, unchanged vectors are reused and obsolete entries are removed. Search checks withdrawal state and the current content hash.
- **Answer.** The latest scan of the current manifest revision supplies allowed IDs. Exact IDs bypass ranking. Other queries combine BM25 and cosine rankings with reciprocal rank fusion. The renderer returns source evidence or abstains. Optional Groq can select only verified excerpts.

| Layer | Implementation |
| --- | --- |
| UI | React, TypeScript, Vite, Tailwind CSS, Lucide |
| API and scanner | Python, FastAPI, Pydantic, packaging, semver |
| Storage | SQLAlchemy, SQLite FTS5, embedded Qdrant |
| Retrieval | Sentence Transformers, all-MiniLM-L6-v2, PyTorch CPU |
| Verification | pytest, Playwright, Chrome, GitHub Actions |

[Database schema and operations](docs/operations.md) · [Frontend](frontend/README.md) · [Retrieval](backend/retrieval/README.md)

## Measured retrieval results

The [frozen run](backend/evaluation/results/summary.json) used **69 questions**, **100 GitHub advisories** and **187 passages**. A separate AI reviewer checked the labels before the dataset was frozen. There was no human sign-off. Generation was evidence-only. Live Groq was not evaluated.

| Method | Recall@5 | Precision@5 | MRR@5 | Valid citations | Unsupported answers | Abstention accuracy | p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BM25 | 42.7% | 9.8% | .436 | 27/28 | 1/24 | 55.1% | 1.04 / 1.83 ms |
| Vector | 72.7% | 15.6% | .745 | 43/43 | 0/41 | 79.7% | 3.92 / 5.16 ms |
| Hybrid | **80.0%** | **18.2%** | **.818** | 50/51 | 1/45 | **85.5%** | 4.01 / 5.60 ms |

Ranking metrics use 55 answerable cases. Precision divides by five even when fewer items qualify. Ten direct ID questions bypass ranking. Latency measures warm local retrieval and rendering over three passes, excluding network, startup and indexing.

Hybrid missed ten answerable questions. On Q33 it also cited an unrelated Astro middleware advisory alongside the correct source-map disclosure. Automated checks measure citation fidelity and relevance within this sample. They cannot establish general answer quality.

![Evaluation dashboard comparing measured retrieval, support and latency](docs/images/evaluation.png)

[Reproduce and manually review labels](docs/review.md) · [Protocol and limitations](backend/evaluation/README.md) · [Per-question evidence](backend/evaluation/results/cases.json)

## Privacy and operating limits

- Intended for one trusted local user. There is no authentication, tenant boundary or database encryption. Keep the UI and API on loopback. Project scoping limits retrieval within this workspace.
- OSV receives pinned package names and versions. Do not scan confidential package identifiers without permission. The application does not install uploaded manifests. Local records include parsed dependencies and scan history.
- **Groq is off by default.** To opt in, export `GROQ_API_KEY` and `GROQ_MODEL` in the API process environment before starting the persistent app, then select Groq in the analyst. Use a secret manager or a hidden shell prompt. Never use a VITE-prefixed secret. [Environment template](.env.example). The provider receives retrieved public IDs, summaries and excerpts. Project names, manifests and the raw question stay local to the application. Provider usage may incur costs. The setup, demo and tests require no external generation.
- Public feeds are incomplete and may change. A clean scan means no known match at query time. The initial sync window is 24 hours. Historical backfill is bounded. The local implementation scans metadata in memory and serializes expensive operations.

## Verify

```sh
.venv/bin/python -m pytest -q backend/tests
.venv/bin/python -m pytest -q backend/tests/live_*.py
./scripts/start.sh --check-demo
(cd frontend && npm run build && npm test)
```

The live tests and browser workflow use public network data and temporary stores. The [CI workflow](.github/workflows/verify.yml) checks frozen files, offline tests and the production build on a standard Linux runner for public repositories. It does not publish the application.

[Operational notes and troubleshooting](docs/operations.md) · [Interview walkthrough and résumé bullets](docs/interview.md)
