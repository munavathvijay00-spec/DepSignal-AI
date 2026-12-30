import json
import re
from collections import Counter
from qdrant_client import models
from .index import COLLECTION

ID = re.compile(r"\b(?:GHSA-[a-z0-9]+-[a-z0-9]+-[a-z0-9]+|[a-z][a-z0-9_-]*-\d{4}-[a-z0-9]+)\b", re.I)
STOP = set("a an in on of the to with for and are is how what which can i my about tell me vulnerability vulnerabilities affected fix patched version versions does this".split())


def terms(text):
    return set(re.findall(r"[a-z0-9]{2,}", text.lower())) - STOP


def citation(row):
    identifier = row["id"]
    if not re.fullmatch(r"[\w.-]+", identifier):
        return None
    prefix = ("https://github.com/advisories/" if row["source"] == "github"
              else "https://osv.dev/vulnerability/")
    link = prefix + identifier
    if link in json.loads(row["links"]):
        return dict(id=identifier, url=link)


def retrieve(index, question, limit=5, *, allowed_ids=None, package=None, method="hybrid"):
    """None means global search. An empty project allowlist grants no evidence."""
    if method not in ("bm25", "vector", "hybrid"):
        raise ValueError("invalid retrieval method")
    if not 1 <= limit <= 20:
        raise ValueError("limit must be 1..20")
    ids = {s.upper() for s in ID.findall(question)}
    if not ids and re.fullmatch(r"[A-Za-z][\w.-]*-[\w.-]*\d[\w.-]*", question.strip()):
        ids.add(question.strip().upper())
    query = terms(question)
    with index.engine.connect() as conn:
        sql = conn.exec_driver_sql
        rows = {}
        for row in sql("SELECT * FROM records WHERE withdrawn IS NULL").mappings():
            names = {row["id"].upper(), *(a.upper() for a in json.loads(row["aliases"]))}
            if ids and not ids <= names:
                continue
            if allowed_ids is not None and not names.intersection(allowed_ids):
                continue
            affected = json.loads(row["affected"])
            if package and not any(a.get("package", {}).get("name") == package for a in affected):
                continue
            if citation(row):
                rows[row["source"], row["id"]] = row
        if ids:
            return [evidence(row) for row in list(rows.values())[:1]]
        if not query or not rows:
            return []
        # A named package narrows contextual answers to evidence for that package.
        explicit = set(re.findall(r"[a-z0-9@][a-z0-9@_./-]*", question.lower()))
        named = {key for key, row in rows.items() if any(
            a.get("package", {}).get("name", "").lower() in explicit
            for a in json.loads(row["affected"]))}
        if named:
            rows = {key: rows[key] for key in named}
        passages = {}
        for p in sql("SELECT * FROM passages").mappings():
            row = rows.get((p["source"], p["advisory"]))
            if row and row["content_hash"] == p["digest"]:
                passages[p["point"]] = (row, p["body"])
        if not passages:
            return []
        lexical, semantic = [], {}
        if method != "vector":
            match = " OR ".join(f'"{term}"' for term in sorted(query)[:32])
            lexical = [p.point for p in sql(
                "SELECT point FROM passages WHERE passages MATCH ? ORDER BY bm25(passages)", (match,))
                if p.point in passages]
        if method != "bm25":
            hits = index.client.query_points(COLLECTION, query=index.embed([question])[0],
                                             limit=min(50, len(passages)), with_payload=False,
                                             query_filter=models.Filter(must=[
                                                 models.HasIdCondition(has_id=list(passages))])).points
            semantic = {p.id: p.score for p in hits if p.id in passages}
        scores = Counter()
        for ranking in (lexical, list(semantic)):
            for rank, point in enumerate(ranking[:50], 1):
                scores[point] += 1 / (60 + rank)
        results, seen = [], set()
        for point, score in scores.most_common():
            row, body = passages[point]
            if row["canonical"] in seen:
                continue
            overlap = len(query & terms(body)) / len(query)
            similarity = semantic.get(point, 0)
            if (method == "vector" or overlap < 0.6) and similarity < 0.62:
                continue
            results.append(dict(evidence(row), excerpt=body[:600], rrf=score))
            seen.add(row["canonical"])
            if len(results) == limit:
                break
        return results


def evidence(row):
    data = json.loads(row["payload"])
    return dict(citation=citation(row), summary=data.get("summary") or "",
                affected=json.loads(row["affected"]),
                excerpt=(data.get("details") or data.get("description") or "")[:600])


def answer(index, question, **scope):
    hits = retrieve(index, question, limit=3, **scope)
    return render_answer(hits)


def render_answer(hits):
    if not hits:
        return dict(mode="abstain", answer="Insufficient evidence.", evidence=[])
    lines = []
    for hit in hits:
        ref = hit["citation"]
        lines.append(f'[{ref["id"]}] {hit["summary"] or hit["excerpt"]}')
        for entry in hit["affected"]:
            name = entry.get("package", {}).get("name")
            if not name:
                continue
            if entry.get("vulnerable_version_range"):
                lines.append(f'{name} affected: {entry["vulnerable_version_range"]}')
            if entry.get("first_patched_version"):
                lines.append(f'{name} first patched: {entry["first_patched_version"]}')
            for interval in entry.get("ranges", []):
                if interval.get("type") in ("ECOSYSTEM", "SEMVER"):
                    lines.append(f'{name} range events: {json.dumps(interval["events"])}')
    return dict(mode="evidence_only", answer="\n".join(lines), evidence=hits)
