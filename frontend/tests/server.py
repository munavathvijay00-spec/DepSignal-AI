from tempfile import TemporaryDirectory
from pathlib import Path
import os
import uvicorn
from backend.api.main import create_app

if __name__ == "__main__":
    os.environ.pop("GROQ_API_KEY", None)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        uvicorn.run(create_app(root / "data.sqlite3", root / "vectors"),
                    host="127.0.0.1", port=18004, access_log=False)
