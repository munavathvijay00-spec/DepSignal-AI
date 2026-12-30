from tempfile import TemporaryDirectory
from pathlib import Path
import json
import os
import uvicorn
from backend.api.main import create_app
from backend.evaluation.run import ROOT, publish

if __name__ == "__main__":
    os.environ.pop("GROQ_API_KEY", None)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        publish(root / "data.sqlite3", json.loads((ROOT / "results/summary.json").read_text()))
        uvicorn.run(create_app(root / "data.sqlite3", root / "vectors"),
                    host="127.0.0.1", port=18004, access_log=False)
