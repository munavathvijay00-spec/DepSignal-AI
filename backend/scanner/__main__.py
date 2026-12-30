import argparse
import json
from pathlib import Path
from .parser import npm_lock, requirements
from .osv import scan


def main():
    parser = argparse.ArgumentParser(description="Check manifest versions against OSV")
    parser.add_argument("manifest", type=Path)
    path = parser.parse_args().manifest
    parse = npm_lock if path.name == "package-lock.json" else requirements
    try:
        rows = list(parse(path.read_text(encoding="utf-8-sig")))
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        parser.error(str(exc))
    results = list(scan(rows))
    print(json.dumps(dict(
        notice="Versions come from the manifest. No known match does not guarantee security.",
        findings=[r for r in results if r["installed_version"]],
        unresolved=[r for r in results if not r["installed_version"]],
    ), indent=2))


if __name__ == "__main__":
    main()
