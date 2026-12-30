from fastapi.testclient import TestClient
from backend.api.main import create_app


def test_live_workflow(tmp_path):
    with TestClient(create_app(tmp_path / "live.sqlite3", tmp_path / "vectors")) as client:
        project = client.post("/projects", json={"name": "local smoke test"}).json()["id"]
        path = f"/projects/{project}"
        assert client.post(path + "/manifest", files={"file": ("requirements.txt", b"requests==2.19.0")}).is_success
        report = client.post(path + "/scans")
        assert report.status_code == 201
        assert report.json()["findings"][0]["status"] == "affected"
        for question in ("CVE-2018-18074", "requests authorization header redirect"):
            reply = client.post(path + "/ask", json={"question": question}).json()
            assert reply["mode"] == "evidence_only"
            assert any(h["citation"]["id"] in {"GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"}
                       for h in reply["evidence"])
