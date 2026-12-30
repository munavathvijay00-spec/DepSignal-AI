import argparse
import json
import time
from datetime import datetime, timedelta, timezone
from .feeds import github, osv, stamp
from .store import database, health, sync


def main():
    parser = argparse.ArgumentParser(description="Sync public advisories into SQLite")
    parser.add_argument("--db", default="depsignal.sqlite3")
    parser.add_argument("--ecosystem", choices=["PyPI", "npm"], action="append")
    parser.add_argument("--since", default=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat())
    parser.add_argument("--interval", type=int, default=0, help="seconds between runs, zero runs once")
    parser.add_argument("--status", action="store_true", help="show local sync state without fetching")
    args = parser.parse_args()
    if args.interval < 0:
        parser.error("interval must be nonnegative")
    start = stamp(args.since)
    engine = database(args.db)
    while True:
        failed = False
        for ecosystem in args.ecosystem or ["PyPI", "npm"]:
            for source, fetch in [("github", github), ("osv", osv)]:
                feed = f"{source}/{ecosystem}"
                max_age = 2 * args.interval if args.interval else 86400
                if args.status:
                    print(json.dumps(dict(feed=feed, **health(engine, feed, max_age))))
                    continue
                try:
                    report = sync(engine, source, ecosystem, start, fetch)
                except Exception as exc:
                    failed = True
                    report = dict(feed=f"{source}/{ecosystem}", error=str(exc))
                report.update(health(engine, feed, max_age))
                print(json.dumps(report), flush=True)
        if args.status or not args.interval:
            return int(failed)
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
