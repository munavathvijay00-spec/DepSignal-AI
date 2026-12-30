# DepSignal AI dashboard

Use the repository root Python virtual environment and a current Node.js
installation (tested with Node 25). Start FastAPI from the root:

```sh
.venv/bin/python -m uvicorn backend.api.main:create_app --factory --host 127.0.0.1 --port 8000 --workers 1 --no-access-log
```

In a second terminal:

```sh
cd frontend
npm ci
npm run dev
```

Open the printed loopback address. For the production bundle use
`npm run build && npm run preview`. Both Vite commands proxy /api to the
local FastAPI process. Keep both servers private. Do not put provider
keys in Vite variables. Groq is optional and configured only in FastAPI.

Create a project, select a manifest, import it, then run a scan.
Overview counts dependency entries from each project's most recent saved
scan, including historical results until another scan completes.
Severity counts are advisory matches per entry, including source aliases.
Unrecognized severity values stay unknown. Feed freshness comes from
the backend. Refreshing the workspace reads local data. Sync explicitly
contacts one public source. A stale snapshot can remain visible during an outage.

## Browser verification

After building, run `npm test` with Google Chrome installed. This starts an
isolated temporary API on port 18004 and Vite preview on 14175. The test
uses public OSV and GitHub data and local MiniLM, disables Groq and removes
the test database on shutdown. It requires internet access and the Python
environment described in ../backend/api/README.md. Screenshots are written
to the ignored test-results directory.
