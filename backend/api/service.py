import json
from datetime import datetime, timezone
from itertools import islice
from uuid import uuid4
from fastapi import HTTPException
from backend.ingestion.store import UPSERT, normalize, regroup
from backend.scanner.parser import requirements, npm_lock
from backend.scanner.osv import scan


def setup(engine):
    with engine.begin() as conn:
        sql = conn.exec_driver_sql
        sql("CREATE TABLE IF NOT EXISTS evaluations(report TEXT NOT NULL)")
        sql("""CREATE TABLE IF NOT EXISTS projects(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, revision INTEGER DEFAULT 0, dependencies TEXT)""")
        sql("""CREATE TABLE IF NOT EXISTS scans(
            id TEXT PRIMARY KEY, project TEXT REFERENCES projects(id), revision INTEGER,
            created TEXT, findings TEXT)""")
        sql("CREATE INDEX IF NOT EXISTS scan_history ON scans(project,created DESC)")


def project(conn, pid):
    row = conn.exec_driver_sql("SELECT * FROM projects WHERE id=?", (str(pid),)).mappings().first()
    if not row:
        raise HTTPException(404, "Project not found")
    return row


def parse(filename, data):
    parser = {"requirements.txt": requirements, "package-lock.json": npm_lock}.get(filename)
    if not parser:
        raise HTTPException(415, "Unsupported manifest")
    if len(data) > 256 * 1024:
        raise HTTPException(413, "Manifest too large")
    try:
        text = data.decode("utf-8-sig")
        if "\0" in text or (parser is requirements and any(len(s) > 4096 for s in text.splitlines())):
            raise ValueError
        rows = list(islice(parser(text), 101))
        if not rows or not any(r["package"] for r in rows):
            raise ValueError
        if len(rows) > 100:
            raise HTTPException(413, "Too many dependencies")
        return rows
    except (ValueError, TypeError, AttributeError, RecursionError, KeyError):
        raise HTTPException(422, "Invalid manifest") from None


def run_scan(engine, pid, fetch):
    with engine.connect() as conn:
        row = project(conn, pid)
    if not row["dependencies"]:
        raise HTTPException(409, "Import a manifest first")
    records = {}
    remaining = 32_000_000

    def capture(body):
        nonlocal remaining
        if remaining <= 0:
            raise ValueError("Scan response limit reached")
        page = fetch(body)
        remaining -= len(json.dumps(page))
        if remaining < 0:
            raise ValueError("Scan response limit reached")
        for item in page.get("vulns", []):
            records[item["id"]] = normalize("osv", item)
        return page

    findings = list(scan(json.loads(row["dependencies"]), capture))
    sid = str(uuid4())
    created = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        sql = conn.exec_driver_sql
        if project(conn, pid)["revision"] != row["revision"]:
            raise HTTPException(409, "Manifest changed during scan")
        if records and sql(UPSERT, list(records.values())).rowcount:
            regroup(sql)
        sql("INSERT INTO scans VALUES(?,?,?,?,?)",
            (sid, str(pid), row["revision"], created, json.dumps(findings)))
    return dict(id=sid, created=created, revision=row["revision"], findings=findings)


def scope(conn, pid):
    revision = project(conn, pid)["revision"]
    data = conn.exec_driver_sql("""SELECT findings FROM scans WHERE project=? AND revision=?
        ORDER BY created DESC LIMIT 1""", (str(pid), revision)).scalar()
    return {a["advisory_id"].upper() for finding in json.loads(data or "[]")
            if finding["status"] == "affected" for a in finding["advisories"]}
