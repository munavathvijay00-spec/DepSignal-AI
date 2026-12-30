import json
import logging
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from threading import Lock
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.datastructures import Headers

from backend.ingestion import feeds
from backend.ingestion.store import database, health, sync
from backend.retrieval.index import Index
from backend.retrieval.search import answer
from backend.scanner.osv import query
from . import schemas as s
from .generation import generate, groq
from .service import parse, project, run_scan, scope, setup

logger = logging.getLogger("depsignal")
MAX_BODY = 272 * 1024


def error(code, message):
    return JSONResponse({"error": {"status": code, "message": message}}, status_code=code)


class BodyLimit:
    """Bound streamed and fixed-length requests before multipart parsing."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST":
            return await self.app(scope, receive, send)
        # Localhost services must not accept form submissions from arbitrary websites.
        headers = Headers(scope=scope)
        origin = headers.get("origin")
        if headers.get("sec-fetch-site") == "cross-site" or (
            origin and origin not in {f"http://{host}:{port}" for host in ("localhost", "127.0.0.1")
                                      for port in (8000, 4173, 5173, 14175)}
        ):
            return await error(403, "External browser origin rejected")(scope, receive, send)
        body = bytearray()
        while True:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            if len(body) + len(event["body"]) > MAX_BODY:
                return await error(413, "Request too large")(scope, receive, send)
            body.extend(event["body"])
            if not event.get("more_body"):
                break

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            data, body = bytes(body), None
            return {"type": "http.request", "body": data, "more_body": False}
        await self.app(scope, replay, send)


def create_app(db="depsignal.sqlite3", vectors=".depsignal/qdrant", model=None,
               fetch=query, provider=groq):
    engine = database(db)
    lock = Lock()

    @contextmanager
    def exclusive():
        if not lock.acquire(blocking=False):
            raise HTTPException(409, "Index busy, retry later")
        try:
            yield
        finally:
            lock.release()

    @asynccontextmanager
    async def lifespan(app):
        setup(engine)
        app.state.index = Index(engine, vectors, model)
        try:
            await run_in_threadpool(refresh)
            yield
        finally:
            app.state.index.client.close()
            engine.dispose()

    api = FastAPI(title="DepSignal AI", lifespan=lifespan)
    api.add_middleware(BodyLimit)
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @api.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return error(422, "Invalid request")

    @api.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        return error(exc.status_code, exc.detail if isinstance(exc, HTTPException) else "Request rejected")

    @api.exception_handler(Exception)
    async def unexpected(request, exc):
        logger.error(json.dumps({"event": "request_failed", "type": type(exc).__name__}))
        return error(500, "Internal service error")

    def refresh():
        try:
            stats = api.state.index.refresh()
            api.state.ready = True
            return stats
        except Exception as exc:
            api.state.ready = False
            logger.error(json.dumps({"event": "index_failed", "type": type(exc).__name__}))
            return None

    @api.post("/index/refresh")
    def rebuild() -> s.IndexResult:
        with exclusive():
            stats = refresh()
            if stats is None:
                raise HTTPException(503, "Index unavailable")
            return stats

    @api.post("/projects", status_code=201)
    def create(body: s.ProjectInput) -> s.Project:
        pid = str(uuid4())
        with engine.begin() as conn:
            conn.exec_driver_sql("INSERT INTO projects(id,name) VALUES(?,?)", (pid, body.name))
        return s.Project(id=pid, name=body.name)

    @api.get("/projects")
    def projects(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)) -> list[s.Project]:
        with engine.connect() as conn:
            return conn.exec_driver_sql("SELECT id,name FROM projects ORDER BY rowid DESC LIMIT ? OFFSET ?",
                                        (limit, offset)).mappings().all()

    @api.post("/projects/{pid}/manifest")
    def upload(pid: UUID, file: UploadFile) -> s.ImportResult:
        rows = parse(file.filename, file.file.read(256 * 1024 + 1))
        with exclusive(), engine.begin() as conn:
            project(conn, pid)
            conn.exec_driver_sql("UPDATE projects SET dependencies=?,revision=revision+1 WHERE id=?",
                                 (json.dumps(rows), str(pid)))
        return {"dependencies": len(rows), "unresolved": sum(not r["installed_version"] for r in rows)}

    @api.post("/projects/{pid}/scans", status_code=201)
    def scan(pid: UUID) -> s.Report:
        with exclusive():
            result = run_scan(engine, pid, fetch)
            result["index_ready"] = refresh() is not None
            return result

    @api.get("/projects/{pid}/scans")
    def history(pid: UUID, limit: int = Query(50, ge=1, le=100),
                offset: int = Query(0, ge=0)) -> list[s.Scan]:
        with engine.connect() as conn:
            project(conn, pid)
            return conn.exec_driver_sql("""SELECT id,created,revision FROM scans WHERE project=?
                ORDER BY created DESC LIMIT ? OFFSET ?""", (str(pid), limit, offset)).mappings().all()

    @api.get("/projects/{pid}/scans/{sid}")
    def report(pid: UUID, sid: UUID) -> s.Report:
        with engine.connect() as conn:
            row = conn.exec_driver_sql("SELECT * FROM scans WHERE project=? AND id=?",
                                       (str(pid), str(sid))).mappings().first()
            if not row:
                raise HTTPException(404, "Scan not found")
            return dict(row) | {"findings": json.loads(row["findings"]), "index_ready": api.state.ready}

    @api.post("/projects/{pid}/ask")
    def ask(pid: UUID, body: s.Question) -> s.Answer:
        with exclusive(), engine.connect() as conn:
            allowed = scope(conn, pid)
            try:
                result = answer(api.state.index, body.question, allowed_ids=allowed)
            except Exception as exc:
                logger.error(json.dumps({"event": "retrieval_failed", "type": type(exc).__name__}))
                raise HTTPException(503, "Retrieval unavailable") from None
        return generate(result, provider) if body.use_groq else result

    @api.get("/advisories")
    def browse(q: str = Query("", max_length=100), limit: int = Query(25, ge=1, le=100),
               offset: int = Query(0, ge=0)) -> list[s.Advisory]:
        with engine.connect() as conn:
            return conn.exec_driver_sql("""SELECT source,id,canonical,modified,
                json_extract(payload,'$.summary') AS summary FROM records
                WHERE withdrawn IS NULL AND instr(lower(id||' '||aliases||' '||
                coalesce(json_extract(payload,'$.summary'),'')),lower(?))>0
                ORDER BY modified DESC,id,source LIMIT ? OFFSET ?""", (q, limit, offset)).mappings().all()

    @api.get("/advisories/{identifier}")
    def detail(identifier: str) -> list[dict]:
        with engine.connect() as conn:
            rows = conn.exec_driver_sql("""SELECT payload FROM records WHERE withdrawn IS NULL
                AND (upper(id)=upper(?) OR EXISTS (
                    SELECT 1 FROM json_each(records.aliases) WHERE upper(value)=upper(?)))""",
                (identifier, identifier))
            items = [json.loads(row[0]) for row in rows]
            if not items:
                raise HTTPException(404, "Advisory not found")
            return items

    @api.post("/sync")
    def update(body: s.SyncInput) -> s.SyncResult:
        with exclusive():
            start = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            def bounded(eco, since):
                feed = {"github": feeds.github, "osv": feeds.osv}[body.source]
                size = 0
                for count, pair in enumerate(feed(eco, since), 1):
                    size += len(json.dumps(pair))
                    if count > 500 or size > 32_000_000:
                        raise ValueError("Feed exceeds API batch limit")
                    yield pair
            try:
                result = sync(engine, body.source, body.ecosystem, start, bounded)
            except Exception:
                raise HTTPException(503, "Advisory feed unavailable") from None
            return dict(result, index=refresh())

    @api.get("/sync/health")
    def status() -> dict[str, s.Health]:
        reports = {}
        for feed in ("github/PyPI", "github/npm", "osv/PyPI", "osv/npm"):
            info = health(engine, feed, 86400)
            reports[feed] = dict(info, error="Sync failed" if info["error"] else None)
        return reports

    @api.get("/evaluations")
    def evaluations() -> list[dict]:
        # Phase 6 will populate evaluation reports.
        with engine.connect() as conn:
            return [json.loads(r[0]) for r in conn.exec_driver_sql(
                "SELECT report FROM evaluations ORDER BY rowid DESC LIMIT 50")]

    return api
