# Local operations and verification

## Storage and ownership

All paths are relative to the repository root. Use one API worker and one
owner of the Qdrant directory. Stop both local servers before backing up a
workspace. Keep the SQLite file and any journal files private. The vector
index can be regenerated from active records.

| Store | Key or scope | Purpose |
| --- | --- | --- |
| SQLite projects | Project UUID | Name, manifest revision, parsed dependency JSON |
| SQLite scans | Scan UUID and project | Timestamp, revision and findings snapshot |
| SQLite records | Source and advisory ID | Aliases, canonical group, ranges, payload, SHA-256, timestamps and references |
| SQLite advisories | Canonical ID, derived view | Cross-source groups and withdrawal state |
| SQLite sync_state | Source/ecosystem | Checkpoint, last success and last error |
| SQLite passages | FTS5 passage point | Search text, source, advisory and digest |
| SQLite evaluations | Append-only report rows in normal use | Measured summary and separately dated operational checks |
| Qdrant | Content-addressed UUID | Passage vector for local similarity search |

A scan and its captured OSV records commit before indexing. The two stores
do not share a transaction. If indexing fails, retry with **Retry index** or
POST /index/refresh. Search ignores records with stale hashes. A failed
feed transaction preserves its earlier checkpoint. The feed health flag is
about the last successful sync. It cannot establish that a provider has
published every issue.

## Security and dependency review

- Local HTTP only. A trusted-host check, browser write-origin checks, upload
  caps and validation reduce exposure. They do not authenticate local clients.
  The allowed browser origins are HTTP on localhost or 127.0.0.1 with ports
  4173, 5173, 8000 and 14175 (test preview). Do not expose the application
  through a tunnel or public reverse proxy.
- Ignore rules cover .env files, databases, vectors, model downloads, logs,
  dependency directories and browser artifacts. Only an empty environment
  template is tracked. Never put keys in a manifest, frontend or screenshot.
- The Mac setup constrains Python dependencies with [the recorded environment](../backend/mac-py314.lock).
  It checks package compatibility with pip check. This is a version snapshot,
  not a signed package inventory or a Python vulnerability audit. npm ci
  follows package-lock.json, including integrity hashes. Run npm audit in
  frontend when registry access is available. Review dependency updates
  before replacing locks. Model assets use a pinned revision and SHA-256.
- Groq is optional and external. To configure it in macOS zsh without putting
  a key in command history, use a terminal dedicated to the API session.
  The app does not automatically load a .env file.

```zsh
read -rs 'GROQ_API_KEY?Groq key: '
echo
read 'GROQ_MODEL?Model ID: '
export GROQ_API_KEY GROQ_MODEL
./scripts/start.sh
unset GROQ_API_KEY GROQ_MODEL
```

The API sends only retrieved public evidence when a user explicitly chooses
Groq. It verifies exact source IDs and verbatim excerpts. The demo disables
Groq. Live provider behavior has not been benchmarked.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| Python version or FTS5 check fails | Select a Python 3.14 installation with FTS5 using PYTHON=python3.14. Use a fresh checkout if the existing virtual environment belongs to another interpreter. |
| Missing model or checksum failure | Check the pinned revision and download connection. Move the suspect file out of .depsignal/model and rerun setup. Do not bypass the hash check. |
| Qdrant directory locked | Stop the other API or CLI process before retrying. |
| Server won't bind | Check for other processes using 8000 and 4173. Stop the prior session with Ctrl+C. |
| Feed stale or rate limited | Wait for provider limits to clear, then retry one source. Use the standalone worker for larger windows. |
| Empty evaluation view | The persistent workspace starts empty. Publish a replay or launch the isolated demo. |
| Browser test cannot start | Install Google Chrome and free ports 18004 and 14175. Run npm run build before npm test. |

## Test boundaries

Offline pytest covers parser normalization, fix intervals, retries, checkpoints,
withdrawals, real local FTS5/Qdrant with deterministic test vectors, API scope,
input limits, browser origins, simulated Groq failures and frozen metric
reconciliation. Live pytest separately checks OSV and a real MiniLM API scan.
Playwright starts temporary stores, exercises the production bundle, captures
screenshots and checks mobile overflow and offline recovery. It requires
network access for the public services. The CI job avoids live calls, model
downloads and browser installation. Standard public-repository runner usage
is described in [GitHub's billing guide](https://docs.github.com/en/billing/concepts/product-billing/github-actions).

### Phase 7 verification record

A clean local clone with the Phase 7 changes applied used a new virtual
environment, npm ci and a fresh download of the pinned model files on
Apple silicon (Python 3.14.7, Node 25.8.2). The installed Python package
versions matched the Mac constraints. All 72 offline tests and both live
tests passed. The production build and one full Chrome workflow passed.
The temporary three-manifest demo returned the expected target IDs,
abstentions and a successful GitHub PyPI refresh. The benchmark replay
matched all saved per-case fields except elapsed time for each of the three
methods. All six frozen file digests matched. These are local observations,
not a guarantee of future feed contents, CI availability or package safety.
