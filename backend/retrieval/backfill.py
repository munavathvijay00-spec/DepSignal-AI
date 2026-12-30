"""One historical page per ecosystem, independent of live feed checkpoints."""
import json
from urllib.parse import urlencode
from backend.ingestion.feeds import get
from backend.ingestion.store import UPSERT, normalize, regroup


def backfill(engine, limit=50, request=get):
    if not 1 <= limit <= 100:
        raise ValueError("limit must be 1..100 per ecosystem")
    batch = []
    for ecosystem in ("pip", "npm"):
        params = urlencode(dict(ecosystem=ecosystem, published="2023-01-01..2024-12-31",
                                sort="published", direction="desc", per_page=limit))
        body, _ = request("https://api.github.com/advisories?" + params)
        for item in json.loads(body)[:limit]:
            if item["published_at"][:4] not in ("2023", "2024"):
                raise ValueError("unexpected publication date")
            batch.append(normalize("github", item))
    with engine.begin() as conn:
        sql = conn.exec_driver_sql
        changed = sql(UPSERT, batch).rowcount if batch else 0
        if changed:
            regroup(sql)
    return {"seen": len(batch), "changed": changed}


if __name__ == "__main__":
    from backend.ingestion.store import database
    print(backfill(database("depsignal.sqlite3")))
