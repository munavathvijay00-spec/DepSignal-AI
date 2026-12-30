import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import create_engine, URL
from .feeds import stamp


def database(path):
    engine = create_engine(URL.create("sqlite", database=str(path)))
    with engine.begin() as conn:
        sql = conn.exec_driver_sql
        sql("""CREATE TABLE IF NOT EXISTS records(
            source TEXT, id TEXT, canonical TEXT, aliases TEXT, affected TEXT,
            links TEXT, published TEXT, modified TEXT, withdrawn TEXT,
            content_hash TEXT, payload TEXT, PRIMARY KEY(source,id))""")
        sql("""CREATE TABLE IF NOT EXISTS sync_state(
            feed TEXT PRIMARY KEY, checkpoint TEXT, last_success TEXT, error TEXT)""")
        sql("""CREATE VIEW IF NOT EXISTS advisories AS
            SELECT canonical AS id, max(modified) AS modified,
            count(*) AS sources, count(withdrawn)=count(*) AS withdrawn
            FROM records GROUP BY canonical""")
    return engine


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def normalize(source, item):
    if source == "github":
        identifier = item["ghsa_id"]
        aliases = {a["value"] for a in item["identifiers"]}
        aliases.add(item.get("cve_id"))
        links = [item["html_url"], *item.get("references", [])]
        affected = item["vulnerabilities"]
        published, modified = item.get("published_at"), item["updated_at"]
        withdrawn = item.get("withdrawn_at")
    else:
        identifier = item["id"]
        aliases = set(item.get("aliases", []))
        links = ["https://osv.dev/vulnerability/" + identifier]
        links.extend(r["url"] for r in item.get("references", []))
        affected = item.get("affected", [])
        published, modified = item.get("published"), item["modified"]
        withdrawn = item.get("withdrawn")
    if not identifier or not isinstance(affected, list):
        raise ValueError("invalid advisory")
    payload = encode(item)
    return (source, identifier, identifier, encode(sorted(aliases - {identifier, None})),
            encode(affected), encode(sorted(set(links))), published, stamp(modified),
            withdrawn, hashlib.sha256(payload.encode()).hexdigest(), payload)


def regroup(sql):
    # Rebuild connected components so a corrected alias can also split a group.
    parent = {}

    def root(key):
        parent.setdefault(key, key)
        while key != parent[key]:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    rows = sql("SELECT source,id,aliases,canonical FROM records").all()
    for _, identifier, aliases, _ in rows:
        for alias in json.loads(aliases):
            a, b = root(identifier), root(alias)
            parent[max(a, b)] = min(a, b)
    changes = [(root(i), s, i) for s, i, _, old in rows if root(i) != old]
    if changes:
        sql("UPDATE records SET canonical=? WHERE source=? AND id=?", changes)


UPSERT = """INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(source,id) DO UPDATE SET aliases=excluded.aliases,
affected=excluded.affected, links=excluded.links, published=excluded.published,
modified=excluded.modified, withdrawn=excluded.withdrawn,
content_hash=excluded.content_hash, payload=excluded.payload
WHERE excluded.modified >= records.modified AND excluded.content_hash != records.content_hash"""


def sync(engine, source, ecosystem, start, fetch):
    feed = f"{source}/{ecosystem}"
    with engine.connect() as conn:
        checkpoint = conn.exec_driver_sql(
            "SELECT checkpoint FROM sync_state WHERE feed=?", (feed,)).scalar() or stamp(start)
    high = checkpoint
    changed = seen = 0
    try:
        # Stage network results outside the database write transaction.
        batch = []
        for cursor, item in fetch(ecosystem, checkpoint):
            batch.append(normalize(source, item))
            high = max(high, cursor)
            seen += 1
        with engine.begin() as conn:
            sql = conn.exec_driver_sql
            if batch:
                changed = sql(UPSERT, batch).rowcount
            if changed:
                regroup(sql)
            sql("""INSERT INTO sync_state VALUES (?,?,?,NULL)
                ON CONFLICT(feed) DO UPDATE SET checkpoint=max(checkpoint,excluded.checkpoint),
                last_success=excluded.last_success,error=NULL""",
                (feed, high, datetime.now(timezone.utc).isoformat()))
        return dict(feed=feed, seen=seen, changed=changed, checkpoint=high)
    except Exception as exc:
        with engine.begin() as conn:
            conn.exec_driver_sql("""INSERT INTO sync_state VALUES (?,?,NULL,?)
                ON CONFLICT(feed) DO UPDATE SET error=excluded.error""",
                (feed, checkpoint, str(exc)[:500]))
        raise


def health(engine, feed, max_age):
    with engine.connect() as conn:
        row = conn.exec_driver_sql(
            "SELECT last_success,error FROM sync_state WHERE feed=?", (feed,)
        ).mappings().first()
    success = row and row["last_success"]
    error = row and row["error"]
    stale = not success or bool(error) or (
        datetime.now(timezone.utc) - datetime.fromisoformat(success)
    ).total_seconds() > max_age
    return dict(last_success=success, error=error, stale=stale)
