from pathlib import Path
from backend.scanner.parser import requirements


def test_demo_inputs_are_inert_single_requirements():
    for folder, version in (("unknown", None), ("patched", "2.20.0"), ("vulnerable", "2.19.0")):
        manifest = Path(__file__).resolve().parents[2] / "demo" / folder / "requirements.txt"
        row, = requirements(manifest.read_text())
        assert row["package"] == "requests"
        assert row["installed_version"] == version
        if version is None:
            assert row["constraint"] == ">=2"
