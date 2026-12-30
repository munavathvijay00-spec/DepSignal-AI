import csv
import json
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlencode, quote, urljoin
from urllib.request import Request, urlopen


def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
        timezone.utc).isoformat(timespec="microseconds")


def get(url, opener=urlopen, sleep=time.sleep):
    for attempt in range(4):
        delay = 2 ** attempt
        try:
            with opener(Request(url, headers={"User-Agent": "DepSignal-AI"}), timeout=30) as r:
                data = r.read(32_000_001)
                if len(data) > 32_000_000:
                    raise ValueError("response exceeds 32 MB")
                return data.decode(), r.headers.get("Link", "")
        except HTTPError as exc:
            if exc.code not in (403, 429, 500, 502, 503, 504) or attempt == 3:
                raise
            retry = exc.headers.get("Retry-After")
            if retry:
                delay = int(retry) if retry.isdigit() else parsedate_to_datetime(retry).timestamp() - time.time()
            elif exc.headers.get("X-RateLimit-Remaining") == "0":
                delay = int(exc.headers["X-RateLimit-Reset"]) - time.time() + 1
            elif exc.code == 403:
                delay = 60
            if delay > 60:
                raise
        except (OSError, HTTPException):
            if attempt == 3:
                raise
        sleep(max(1, delay))


def github(ecosystem, since, request=get):
    url = "https://api.github.com/advisories?" + urlencode({
        "ecosystem": {"PyPI": "pip", "npm": "npm"}[ecosystem],
        "sort": "updated", "direction": "desc", "per_page": 100})
    visited = set()
    while url:
        if url in visited or not url.startswith("https://api.github.com/advisories?"):
            raise ValueError("invalid GitHub pagination link")
        visited.add(url)
        body, links = request(url)
        page = json.loads(body)
        if not isinstance(page, list):
            raise ValueError("expected GitHub advisory list")
        for record in page:
            modified = stamp(record["updated_at"])
            if modified < since:
                return
            yield modified, record
        match = re.search(r'<([^>]+)>;\s*rel="next"', links)
        url = urljoin(url, match[1]) if match else None


def osv(ecosystem, since, request=get):
    base = f"https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/"
    index, _ = request(base + "modified_id.csv")
    seen = set()
    for timestamp, identifier in csv.reader(index.splitlines()):
        modified = stamp(timestamp)
        if modified < since:
            break
        if identifier in seen:
            continue
        seen.add(identifier)
        body, _ = request(base + quote(identifier, safe="") + ".json")
        record = json.loads(body)
        if record["id"] != identifier:
            raise ValueError("OSV index mismatch")
        yield modified, record
