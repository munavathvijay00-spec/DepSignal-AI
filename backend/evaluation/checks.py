"""Separate live checks. No benchmark queries or private workspace data."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.ingestion.feeds import github, osv
from backend.ingestion.store import database, health, sync
from backend.scanner.osv import scan
from backend.scanner.parser import requirements


def scanner():
    target = {"GHSA-x84v-xcm2-53pg", "PYSEC-2018-28", "CVE-2018-18074"}
    rows = scan(requirements("requests==2.19.0\nrequests==2.20.0\nrequests>=2"))
    output = []
    for row, expected in zip(rows, ["affected", "patched", "unknown"], strict=True):
        matches = [m for m in row["advisories"] if m["advisory_id"] in target]
        outcome = "unknown" if row["status"] == "unknown" or row.get("reason") else (
            "affected" if matches else "patched")
        output.append(dict(version=row["installed_version"] or row["constraint"],
                           expected=expected, observed=outcome, overall=row["status"],
                           fixes=sorted({v for m in matches for v in m["fixed_versions"]})))
    return output


def check(engine):
    start = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    results = []
    for source, fetch in (("github", github), ("osv", osv)):
        for ecosystem in ("PyPI", "npm"):
            first = sync(engine, source, ecosystem, start, fetch)
            second = sync(engine, source, ecosystem, start, fetch)
            results.append(dict(first=first, repeat=second,
                                health=health(engine, first["feed"], 86400)))
    with engine.connect() as conn:
        sql = conn.exec_driver_sql
        records = sql("SELECT count(*) FROM records").scalar()
        groups = sql("SELECT count(*) FROM advisories").scalar()
        duplicates = sql("""SELECT count(*) FROM (SELECT source,id FROM records
                          GROUP BY source,id HAVING count(*)>1)""").scalar()
    return dict(feeds=results, records=records, canonical=groups, duplicates=duplicates)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        engine = database(Path(tmp) / "checks.sqlite3")
        data = dict(scanner=scanner(), ingestion=check(engine), checked=datetime.now(timezone.utc).isoformat())
        engine.dispose()
        output = Path(".depsignal/live-checks.json")
        output.parent.mkdir(exist_ok=True)
        output.write_text(json.dumps(data, indent=2) + "\n")
        print(data)
