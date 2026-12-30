import json
import numpy as np
import pytest
from backend.ingestion.store import database, sync, stamp
from backend.retrieval.backfill import backfill
from backend.retrieval.index import Index
from backend.retrieval.search import answer, retrieve

DATE = "2024-02-01T00:00:00Z"
ITEM = dict(id="PYSEC-2024-1", aliases=["CVE-2024-1111"], modified=DATE,
            summary="Widget SQL injection", details="Unsafe query construction",
            affected=[dict(package=dict(name="widget"), ranges=[dict(
                type="ECOSYSTEM", events=[{"introduced": "0"}, {"fixed": "2"}])])])
OTHER = dict(ITEM, id="PYSEC-2024-2", aliases=[], summary="Cookie leak",
             affected=[], details="session exposure")


class Encoder:
    """Deterministic unit-test vectors; exercise real local Qdrant and FTS5."""
    def encode(self, texts, **kwargs):
        vectors = np.zeros((len(texts), 384))
        for i, text in enumerate(texts):
            text = text.lower()
            axis = 0 if "sql" in text or "database" in text else 1 if "cookie" in text else 2
            vectors[i, axis] = 1
        return vectors


def put(idx, *records):
    sync(idx.engine, "osv", "PyPI", DATE,
         lambda *_: [(stamp(r["modified"]), r) for r in records])


@pytest.fixture
def idx(tmp_path):
    index = Index(database(tmp_path / "data.sqlite3"), tmp_path / "vectors", Encoder())
    put(index, ITEM, OTHER)
    assert index.refresh()["embedded"] == 2
    yield index
    index.client.close()
    index.engine.dispose()


def test_retrieval(idx):
    for query in ("SQL injection", "database", "unsafe construction"):
        hit = retrieve(idx, query)[0]
        assert hit["citation"]["id"] == ITEM["id"]
    assert retrieve(idx, "SQL", package="other") == []
    assert retrieve(idx, "SQL", allowed_ids=[]) == []


@pytest.mark.parametrize("query", ["CVE-2024-1111", "explain pysec-2024-1"])
def test_exact_and_citations(idx, query):
    result = answer(idx, query)
    assert result["mode"] == "evidence_only"
    hit, = result["evidence"]
    assert hit["citation"] == {"id": ITEM["id"], "url": "https://osv.dev/vulnerability/PYSEC-2024-1"}
    assert hit["summary"] == ITEM["summary"]
    assert hit["affected"] == ITEM["affected"]
    assert '"fixed": "2"' in result["answer"]


@pytest.mark.parametrize("query", ["SQL CVE-2024-9999", "astronomy", "", "OR *"])
def test_abstention(idx, query):
    assert answer(idx, query)["mode"] == "abstain"


def test_update_and_remove(idx):
    assert idx.refresh()["embedded"] == 0
    put(idx, dict(ITEM, summary="Corrected SQL advisory"))
    assert idx.refresh() == dict(embedded=1, removed=1, total=2)
    assert "Corrected" in retrieve(idx, "SQL")[0]["summary"]
    put(idx, dict(ITEM, withdrawn=DATE))
    assert not retrieve(idx, "SQL")
    assert not retrieve(idx, ITEM["id"])
    assert idx.refresh() == dict(embedded=0, removed=1, total=1)
    assert len(list(idx.points())) == 1
    with idx.engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT count(*) FROM passages").scalar() == 1


def test_backfill_and_github_link(idx):
    gh = dict(ghsa_id="GHSA-aaaa-bbbb-cccc", identifiers=[], updated_at=DATE,
              published_at=DATE, html_url="https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
              summary="Synthetic advisory", vulnerabilities=[])
    def request(url):
        assert "per_page=1" in url
        return json.dumps([gh, gh]), ""
    assert backfill(idx.engine, 1, request) == {"seen": 2, "changed": 1}
    assert backfill(idx.engine, 1, request)["changed"] == 0
    assert retrieve(idx, gh["ghsa_id"])[0]["citation"]["url"] == gh["html_url"]
    with idx.engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT count(*) FROM sync_state").scalar() == 1


def test_reject_mismatched_citation(idx):
    with idx.engine.begin() as conn:
        conn.exec_driver_sql("UPDATE records SET links='[]'")
    assert not retrieve(idx, ITEM["id"])


def test_named_package(idx):
    assert [h["citation"]["id"] for h in retrieve(idx, "widget cookie")] == []


def test_reopen_and_repair(idx, tmp_path):
    idx.client.close()
    reopened = Index(idx.engine, tmp_path / "vectors", Encoder())
    try:
        assert reopened.refresh()["embedded"] == 0
        assert retrieve(reopened, "database")[0]["citation"]["id"] == ITEM["id"]
    finally:
        reopened.client.close()


def test_evaluation_methods(idx, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("BM25 invoked vector search")
    with monkeypatch.context() as patch:
        patch.setattr(idx, "embed", unexpected)
        assert retrieve(idx, "SQL", method="bm25")[0]["citation"]["id"] == ITEM["id"]
    assert retrieve(idx, "database", method="vector")[0]["citation"]["id"] == ITEM["id"]
    for method in ("vector", "hybrid", "bm25"):
        assert not retrieve(idx, "SQL", method=method, allowed_ids=[])
