"""Run local preview and API together. Demo data never enters the user's database."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
from contextlib import ExitStack

import uvicorn
from fastapi.testclient import TestClient

from backend.api.main import create_app
from backend.evaluation.run import ROOT, publish

TARGET = {"GHSA-x84v-xcm2-53pg", "PYSEC-2018-28", "CVE-2018-18074"}


def demo(client):
    for case in ("unknown", "patched", "vulnerable"):
        project = client.post("/projects", json={"name": "Demo · " + case}).raise_for_status().json()
        path = "/projects/" + project["id"]
        manifest = Path("demo", case, "requirements.txt")
        client.post(path + "/manifest", files={"file": (manifest.name, manifest.read_bytes())}).raise_for_status()
        result = client.post(path + "/scans").raise_for_status().json()
        finding, = result["findings"]
        matches = [r for r in finding["advisories"] if r["advisory_id"] in TARGET]
        if not result["index_ready"]:
            raise RuntimeError("Local index unavailable. Check setup.")
        if case == "unknown":
            if finding["installed_version"] or finding["status"] != "unknown":
                raise RuntimeError("Expected an unresolved range")
        elif finding["status"] == "unknown" or finding.get("reason"):
            raise RuntimeError("OSV lookup incomplete. Retry when the public service is available.")
        elif bool(matches) != (case == "vulnerable"):
            raise RuntimeError("Public advisory changed. Review the patch boundary.")
        print(case, "overall:", finding["status"], "target IDs:", [m["advisory_id"] for m in matches])
        reply = client.post(path + "/ask", json={"question": "CVE-2018-18074"}).raise_for_status().json()
        if case == "vulnerable":
            if not any(e["citation"]["id"] in TARGET for e in reply["evidence"]):
                raise RuntimeError("Expected source evidence is missing")
            print(reply["evidence"][0]["citation"]["url"])
        elif reply["mode"] != "abstain":
            raise RuntimeError("Unexpected cross-project answer")
    response = client.post("/sync", json={"source": "github", "ecosystem": "PyPI"})
    print("GitHub PyPI sync:", response.status_code, client.get("/sync/health").json()["github/PyPI"])
    if not response.is_success:
        print("Refresh failed. Retry in Live intelligence.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--check-demo", action="store_true", help="Run the temporary demo without servers")
    args = parser.parse_args()
    with ExitStack() as stack:
        if args.demo or args.check_demo:
            os.environ.pop("GROQ_API_KEY", None)
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            db, vectors = root / "demo.sqlite3", root / "vectors"
            publish(db, json.loads((ROOT / "results/summary.json").read_text()))
            with TestClient(create_app(db, vectors)) as client:
                demo(client)
            if args.check_demo:
                return
            app = create_app(db, vectors)
        else:
            app = create_app()
        env = {k: v for k, v in os.environ.items() if not k.startswith("GROQ_")}
        preview = subprocess.Popen(["node_modules/.bin/vite", "preview", "--host", "127.0.0.1",
                                    "--port", "4173", "--strictPort"], cwd="frontend", env=env)
        try:
            try:
                preview.wait(timeout=1)
            except subprocess.TimeoutExpired:
                uvicorn.run(app, host="127.0.0.1", port=8000, access_log=False)
            else:
                raise SystemExit("Preview unavailable. Check port 4173.")
        finally:
            if preview.poll() is None:
                preview.terminate()
            preview.wait()


if __name__ == "__main__":
    main()
