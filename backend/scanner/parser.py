import re
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


def requirements(text):
    pending = ""
    for number, raw in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if not line:
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line, pending = pending + line, ""
        line = re.sub(r"\s+--hash(?:=|\s+)\w+:[a-fA-F0-9]+", "", line)
        row = dict(line=number, ecosystem="PyPI", package=None, installed_version=None)
        try:
            req = Requirement(line)
        except InvalidRequirement:
            yield dict(row, reason="unsupported or invalid requirement")
            continue
        row["package"] = canonicalize_name(req.name)
        specs = list(req.specifier)
        if req.url:
            row["reason"] = "direct reference"
        elif req.marker:
            row["reason"] = "conditional requirement"
            row["marker"] = str(req.marker)
        elif len(specs) == 1 and specs[0].operator == "==" and "*" not in specs[0].version:
            row["installed_version"] = str(Version(specs[0].version))
        else:
            row.update(reason="unresolved version", constraint=str(req.specifier))
        yield row
    if pending:
        yield dict(line=number, ecosystem="PyPI", package=None, installed_version=None,
                   reason="incomplete continuation")


def npm_lock(text):
    import json

    lock = json.loads(text)
    if lock.get("lockfileVersion") not in (2, 3) or not isinstance(lock.get("packages"), dict):
        raise ValueError("Expected package-lock.json v2 or v3")
    for path, metadata in lock["packages"].items():
        if not path:
            continue
        name = metadata.get("name") or path.split("node_modules/")[-1]
        version = metadata.get("version", "")
        row = dict(path=path, ecosystem="npm", package=name, installed_version=None)
        if (metadata.get("link") or "node_modules/" not in path
                or not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name, re.ASCII)
                or not isinstance(version, str)
                or not re.fullmatch(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}"
                                    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
                                    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", version, re.ASCII)):
            row["reason"] = "local or unresolved dependency"
        else:
            row["installed_version"] = version
        yield row
