import argparse
import json
from backend.ingestion.store import database
from .index import Index
from .search import answer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("question", nargs="?")
    parser.add_argument("--package")
    args = parser.parse_args()
    index = Index(database("depsignal.sqlite3"))
    try:
        result = (answer(index, args.question, package=args.package)
                  if args.question else index.refresh())
        print(json.dumps(result, indent=2))
    finally:
        index.client.close()


if __name__ == "__main__":
    main()
