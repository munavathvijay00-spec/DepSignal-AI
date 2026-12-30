import json
import semver
from packaging.version import Version
from http.client import HTTPException
from urllib.request import Request, urlopen
from packaging.utils import canonicalize_name


def query(body):
    request = Request("https://api.osv.dev/v1/query", json.dumps(body).encode(),
                      {"Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        return json.loads(response.read(8_000_001))


def applicable_fix(events, ecosystem, version):
    """Only an explicit fixed event can close a matching affected interval."""
    parse = Version if ecosystem == "PyPI" else semver.Version.parse
    try:
        current = parse(version)
        active = False
        for event in events:
            if "introduced" in event:
                start = event["introduced"]
                active = start == "0" or parse(start) <= current
            elif "fixed" in event:
                if active and current < parse(event["fixed"]):
                    return event["fixed"]
                active = False
            else:
                # last_affected and limit do not establish a patched release.
                active = False
    except (ValueError, TypeError):
        return None


def advisory(record, package, version):
    fixes = set()
    severity = record.get("severity") or record.get("database_specific", {}).get("severity")
    matched = False
    for entry in record["affected"]:
        target = entry["package"]
        name = target["name"]
        if target["ecosystem"] == "PyPI":
            name = canonicalize_name(name)
        if target["ecosystem"] != package["ecosystem"] or name != package["name"]:
            continue
        matched = True
        severity = entry.get("severity") or severity
        for interval in entry.get("ranges", []):
            if interval["type"] in ("ECOSYSTEM", "SEMVER"):
                fix = applicable_fix(interval["events"], package["ecosystem"], version)
                if fix:
                    fixes.add(fix)
    if not matched or not record["id"]:
        raise ValueError("invalid advisory")
    return dict(advisory_id=record["id"], severity=severity or "unknown",
                fixed_versions=sorted(fixes),
                references=[ref["url"] for ref in record.get("references", [])])


def check(package, version, fetch):
    body = dict(package=package, version=version)
    records = {}
    try:
        for _ in range(20):
            page = fetch(body.copy())
            if set(page) - {"vulns", "next_page_token"} or not isinstance(page.get("vulns", []), list):
                raise ValueError("invalid response")
            for item in page.get("vulns", []):
                if not item.get("withdrawn"):
                    records[item["id"]] = advisory(item, package, version)
            token = page.get("next_page_token")
            if not token:
                return dict(status="affected" if records else "no known match",
                            advisories=list(records.values()))
            body["page_token"] = token
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError):
        pass
    return dict(status="affected" if records else "unknown", reason="incomplete OSV lookup",
                advisories=list(records.values()))


def scan(rows, fetch=query):
    cache = {}
    for row in rows:
        version = row["installed_version"]
        if version is None:
            yield dict(row, status="unknown", advisories=[])
            continue
        key = row["ecosystem"], row["package"], version
        if key not in cache:
            cache[key] = check(dict(ecosystem=key[0], name=key[1]), version, fetch)
        yield dict(row, **cache[key])
