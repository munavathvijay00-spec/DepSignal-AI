import json
import pytest
import numpy as np
from fastapi.testclient import TestClient
from backend.api.main import create_app
from backend.ingestion import feeds


class Vectors:
    def encode(self, texts, **kwargs):
        vectors = np.zeros((len(texts), 384))
        vectors[:, 0] = 1
        return vectors


def fetch(body):
    name = body["package"]["name"]
    if name == "offline":
        raise TimeoutError("private timeout")
    if body["version"] == "2":
        return {}
    number = 1 if name == "alpha" else 2
    return {"vulns": [dict(id=f"PYSEC-2024-{number}", modified="2024-01-01T00:00:00Z",
                           aliases=[f"CVE-2024-100{number}"], summary=f"{name} data disclosure",
                           affected=[dict(package=body["package"], ranges=[dict(
                               type="ECOSYSTEM", events=[{"introduced": "0"}, {"fixed": "2"}])])])]}


@pytest.fixture
def client(tmp_path):
    def provider(public):
        assert "private" not in json.dumps(public)
        identifier = next(iter(public))
        return {"claims": [{"id": identifier, "quote": public[identifier][0]}]}
    app = create_app(tmp_path / "data.sqlite3", tmp_path / "vectors", Vectors(), fetch, provider)
    with TestClient(app) as c:
        yield c


def create(client):
    return "/projects/" + client.post("/projects", json={"name": "private"}).json()["id"]


def upload(client, path, content, name="requirements.txt"):
    return client.post(path + "/manifest", files={"file": (name, content)})


def ask(client, path, question, use=False):
    response = client.post(path + "/ask", json=dict(question=question, use_groq=use))
    assert response.is_success
    return response.json()


def test_workflow_and_isolation(client):
    a, b = create(client), create(client)
    assert client.post(a + "/scans").status_code == 409
    assert upload(client, a, "alpha==1\nother>=2").json()["unresolved"] == 1
    first = client.post(a + "/scans").json()
    assert first["findings"][0]["advisories"][0]["fixed_versions"] == ["2"]
    assert first["findings"][1]["status"] == "unknown"
    assert ask(client, b, "CVE-2024-1001")["mode"] == "abstain"
    upload(client, b, "beta==1")
    client.post(b + "/scans")
    assert client.get(b + "/scans/" + first["id"]).status_code == 404
    assert client.get(a + "/scans/" + first["id"]).json() == first
    assert ask(client, b, "CVE-2024-1001")["mode"] == "abstain"
    assert ask(client, a, "PYSEC-2024-2")["mode"] == "abstain"
    for path, name in [(a, "alpha"), (b, "beta")]:
        hit, = ask(client, path, "data disclosure")["evidence"]
        assert hit["summary"].startswith(name)
    generated = ask(client, a, "private CVE-2024-1001", True)
    assert generated["mode"] == "groq"
    assert generated["answer"] == "[PYSEC-2024-1] alpha data disclosure"
    upload(client, a, "alpha==2")
    assert ask(client, a, "alpha")["mode"] == "abstain"
    assert client.post(a + "/scans").json()["findings"][0]["status"] == "no known match"
    assert ask(client, a, "alpha")["mode"] == "abstain"
    assert len(client.get(a + "/scans").json()) == 2
    assert len(client.get("/projects").json()) == 2
    assert len(client.get("/advisories?q=alpha").json()) == 1
    assert client.get("/evaluations").json() == []


@pytest.mark.parametrize("failure", ["timeout", "fake_id", "fake_quote", "disabled"])
def test_fallback(tmp_path, failure, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    def provider(public):
        if failure == "timeout":
            raise TimeoutError("secret")
        return {"claims": [{"id": "unknown" if failure == "fake_id" else "PYSEC-2024-1",
                            "quote": "made up" if failure == "fake_quote" else "alpha data disclosure"}]}
    kwargs = {} if failure == "disabled" else dict(provider=provider)
    with TestClient(create_app(tmp_path / "db", tmp_path / "vectors", Vectors(), fetch, **kwargs)) as c:
        path = create(c)
        upload(c, path, "alpha==1")
        c.post(path + "/scans")
        reply = ask(c, path, "alpha", True)
        assert reply["mode"] == "evidence_only"
        assert reply == ask(c, path, "alpha")


def test_limits_and_safe_errors(client):
    path = create(client)
    assert upload(client, path, "123", "bad.exe").status_code == 415
    assert upload(client, path, "bad", "package-lock.json").status_code == 422
    assert upload(client, path, "a==1\n" * 101).status_code == 413
    for size in [262145, 300000]:
        assert upload(client, path, b"a" * size).status_code == 413
    bad = client.post(path + "/ask", json={"question": " ", "allowed_ids": ["private"]})
    assert bad.status_code == 422 and "private" not in bad.text
    upload(client, path, "offline==1")
    result = client.post(path + "/scans")
    assert "private" not in result.text and result.json()["findings"][0]["status"] == "unknown"


def test_sync_and_withdrawal(client, monkeypatch):
    path = create(client)
    upload(client, path, "alpha==1")
    client.post(path + "/scans")
    def offline(*args):
        raise TimeoutError("secret")
    monkeypatch.setattr(feeds, "osv", offline)
    body = dict(source="osv", ecosystem="PyPI")
    failure = client.post("/sync", json=body)
    assert failure.status_code == 503 and "secret" not in failure.text
    assert "secret" not in client.get("/sync/health").text
    item = fetch(dict(package=dict(name="alpha", ecosystem="PyPI"), version="1"))["vulns"][0]
    item.update(modified="2026-01-01T00:00:00Z", withdrawn="2026-01-01T00:00:00Z")
    monkeypatch.setattr(feeds, "osv", lambda eco, cursor: [(cursor, item)])
    assert client.post("/sync", json=body).json()["index"]["removed"] == 1
    assert not client.get("/sync/health").json()["osv/PyPI"]["stale"]
    assert ask(client, path, "PYSEC-2024-1")["mode"] == "abstain"


def test_index_recovery(client, monkeypatch):
    path = create(client)
    upload(client, path, "alpha==1")
    def fail():
        raise RuntimeError("private")
    with monkeypatch.context() as patch:
        patch.setattr(client.app.state.index, "refresh", fail)
        report = client.post(path + "/scans").json()
        assert not report["index_ready"]
        assert client.post("/index/refresh").status_code == 503
    assert client.post("/index/refresh").json()["embedded"] == 1
    assert client.get(path + "/scans/" + report["id"]).json()["index_ready"]
    assert client.get("/advisories/CVE-2024-1001").json()[0]["id"] == "PYSEC-2024-1"
    assert ask(client, path, "alpha")["mode"] == "evidence_only"


def test_retrieval_outage_keeps_exact_lookup(client, monkeypatch):
    path = create(client)
    upload(client, path, "alpha==1")
    client.post(path + "/scans")

    def unavailable(*args, **kwargs):
        raise RuntimeError("private model path")

    monkeypatch.setattr(client.app.state.index, "embed", unavailable)
    response = client.post(path + "/ask", json={"question": "alpha disclosure"})
    assert response.status_code == 503
    assert "private" not in response.text
    assert ask(client, path, "CVE-2024-1001")["mode"] == "evidence_only"


def test_groq_transport_privacy_and_failure(tmp_path, monkeypatch):
    import httpx

    calls = []

    def post(url, **kwargs):
        calls.append(kwargs["json"]["messages"])
        raise httpx.ConnectError("private provider details")

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setenv("GROQ_API_KEY", "test-only")
    monkeypatch.setenv("GROQ_MODEL", "test-model")
    with TestClient(create_app(tmp_path / "db", tmp_path / "vectors", Vectors(), fetch)) as c:
        path = create(c)
        upload(c, path, "alpha==1\nprivate-dependency>=3")
        c.post(path + "/scans")
        assert ask(c, path, "CVE-2024-1002", True)["mode"] == "abstain"
        assert not calls
        reply = ask(c, path, "private question CVE-2024-1001", True)
        assert reply == ask(c, path, "CVE-2024-1001")
        messages, = calls
        assert "private" not in json.dumps(messages)
        assert "alpha==1" not in json.dumps(messages)
        assert set(json.loads(messages[-1]["content"])) == {"PYSEC-2024-1"}


def test_local_browser_writes(client):
    for headers in ({"Origin": "https://example.org"}, {"Origin": "null"},
                    {"Sec-Fetch-Site": "cross-site"}):
        assert client.post("/projects", headers=headers, json={"name": "blocked"}).status_code == 403
    assert client.get("/projects").json() == []
    assert client.post("/projects", headers={"Origin": "http://127.0.0.1:4173"},
                       json={"name": "local"}).status_code == 201
