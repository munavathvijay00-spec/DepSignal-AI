import json
from urllib.error import HTTPError
import pytest
from backend.ingestion.feeds import get, github, osv, stamp
from backend.ingestion.store import database, sync

START = "2025-01-01T00:00:00Z"
FIRST = "2025-01-02T00:00:00Z"
NEXT = "2025-01-03T00:00:00Z"
ITEM = dict(id="TEST-1", aliases=["GHSA-test"], modified=FIRST, published=START,
            affected=[{"versions": ["1"]}], references=[{"url": "https://example.org"}])
GH = dict(ghsa_id="GHSA-test", identifiers=[{"value": "CVE-test"}],
          html_url="https://example.org", vulnerabilities=[], updated_at=FIRST)


@pytest.fixture
def db(tmp_path):
    engine = database(tmp_path / "test.sqlite3")
    yield engine
    engine.dispose()


def read(db, table):
    with db.connect() as conn:
        return conn.exec_driver_sql("SELECT * FROM " + table).mappings().all()


def run(db, *items):
    return sync(db, "osv", "PyPI", START,
                lambda eco, cursor: [(stamp(i["modified"]), i) for i in items])


def test_repeat_change_and_withdrawal(db):
    assert run(db, ITEM, ITEM)["changed"] == 1
    original, = read(db, "records")
    assert run(db, ITEM)["changed"] == 0
    changed = dict(ITEM, modified=NEXT, affected=[{"versions": ["2"]}])
    assert run(db, changed)["changed"] == 1
    updated, = read(db, "records")
    assert updated["content_hash"] != original["content_hash"]
    assert json.loads(updated["affected"]) == changed["affected"]
    assert updated["published"] == START
    assert "https://example.org" in updated["links"]
    assert run(db, ITEM)["changed"] == 0
    assert run(db, dict(changed, withdrawn=NEXT))["changed"] == 1
    assert read(db, "advisories")[0]["withdrawn"] == 1


def test_cross_source_alias_and_correction(db):
    run(db, ITEM)
    sync(db, "github", "PyPI", START, lambda *_: [(stamp(FIRST), GH)])
    group, = read(db, "advisories")
    assert group["id"] == "CVE-test" and group["sources"] == 2
    run(db, dict(ITEM, aliases=[], modified=NEXT))
    assert len(read(db, "advisories")) == 2


def test_failure_and_resume(db):
    run(db, ITEM)
    before, = read(db, "sync_state")
    def broken(eco, cursor):
        assert cursor == stamp(FIRST)
        yield stamp(NEXT), dict(ITEM, modified=NEXT)
        raise TimeoutError("offline")
    with pytest.raises(TimeoutError):
        sync(db, "osv", "PyPI", START, broken)
    state, = read(db, "sync_state")
    assert state["last_success"] == before["last_success"]
    assert state["error"] == "offline" and state["checkpoint"] == stamp(FIRST)
    assert read(db, "records")[0]["modified"] == stamp(FIRST)
    run(db, dict(ITEM, modified=NEXT))
    state, = read(db, "sync_state")
    assert state["checkpoint"] == stamp(NEXT) and state["error"] is None


def test_github_pages_include_ties():
    link = ' <https://api.github.com/advisories?after=abc>; rel="next"'
    pages = iter([(json.dumps([dict(GH, updated_at=NEXT)]), link),
                  (json.dumps([GH, dict(GH, updated_at=START)]), "")])
    assert [c for c, _ in github("PyPI", stamp(FIRST), lambda _: next(pages))] == [
        stamp(NEXT), stamp(FIRST)]


def test_osv_index():
    calls = []
    def request(url):
        calls.append(url)
        if url.endswith(".csv"):
            return f"{FIRST},TEST-1\n{FIRST},TEST-1\n{START},OLD", ""
        return json.dumps(ITEM), ""
    assert list(osv("PyPI", stamp(FIRST), request)) == [(stamp(FIRST), ITEM)]
    assert len(calls) == 2


@pytest.mark.parametrize("code,headers,delays", [
    (429, {"Retry-After": "5"}, [5, 5, 5]), (503, {}, [1, 2, 4]),
    (403, {"Retry-After": "600"}, []), (404, {}, [])])
def test_bounded_retries(code, headers, delays):
    def fail(req, timeout):
        raise HTTPError(req.full_url, code, "failed", headers, None)
    slept = []
    with pytest.raises(HTTPError):
        get("https://example.org", fail, slept.append)
    assert slept == delays


def test_health(db):
    from backend.ingestion.store import health
    assert health(db, "osv/PyPI", 3600)["stale"]
    run(db, ITEM)
    assert not health(db, "osv/PyPI", 3600)["stale"]
    assert health(db, "osv/PyPI", 0)["stale"]
