"""Rebuild an isolated index and evaluate the frozen questions, without generation APIs."""
import argparse
import hashlib
import json
import math
import platform
import random
import statistics
import tempfile
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns

from backend.api.service import setup
from backend.ingestion.store import database, normalize, regroup, UPSERT
from backend.retrieval.index import Index, REVISION
from backend.retrieval.search import retrieve, render_answer

ROOT = Path(__file__).parent
METHODS = ("bm25", "vector", "hybrid")
REPEATS = 3


def load():
    for line in (ROOT / "freeze.sha256").read_text().splitlines():
        digest, name = line.split()
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Frozen input changed: {name}")
    cases = json.loads((ROOT / "heldout.json").read_text())
    corpus = {r["ghsa_id"]: r for r in json.loads((ROOT / "corpus.json").read_text())}
    for case in cases:
        for key, summary in case["expected"].items():
            if corpus[key]["summary"] != summary or corpus[key]["withdrawn_at"]:
                raise ValueError(key)
            if case["allowed"] is not None and key not in case["allowed"]:
                raise ValueError("gold outside project")
    return cases, corpus


def score(case, corpus, hits, reply):
    gold = case["expected"]
    ids = [h["citation"]["id"] for h in hits]
    ranks = [n for n, key in enumerate(ids, 1) if key in gold]
    refs, correct = [], 0
    supported = set()
    for hit in reply["evidence"]:
        ref = hit["citation"]
        key = ref["id"]
        refs.append(ref)
        record = corpus.get(key)
        if not record or key not in gold or ref["url"] != record["html_url"]:
            continue
        line = f'[{key}] {gold[key]}'
        if line not in reply["answer"].splitlines() or hit["summary"] != gold[key]:
            continue
        correct += 1
        supported.add(line)
        for v in record["vulnerabilities"]:
            name = v["package"]["name"]
            for field, label in [("vulnerable_version_range", "affected"),
                                 ("first_patched_version", "first patched")]:
                if v.get(field):
                    supported.add(f"{name} {label}: {v[field]}")
    abstain = reply["mode"] == "abstain"
    unsupported = not abstain and (not refs or correct != len(refs)
                                   or not set(reply["answer"].splitlines()) <= supported)
    return dict(case=case["case"], category=case["category"], relevant=len(gold),
                ids=ids, recall=len(ranks)/len(gold) if gold else None,
                precision=len(ranks)/5 if gold else None, rr=1/ranks[0] if ranks else 0,
                citations=refs, correct=correct, answer=reply["answer"], abstain=abstain,
                unsupported=unsupported, outside_scope=case["allowed"] is not None
                and bool(set(ids) - set(case["allowed"])))


def ratio(a, b):
    return round(a/b, 6) if b else None


def summarize(rows):
    positive = [r for r in rows if r["relevant"]]
    timings = sorted(t for r in rows for t in r["ms"])
    answered = sum(not r["abstain"] for r in rows)
    citations = sum(len(r["citations"]) for r in rows)
    correct = sum(r["correct"] for r in rows)
    unsupported = sum(r["unsupported"] for r in rows)
    return dict(n=len(rows), answerable=len(positive), answered=answered,
                recall5=ratio(sum(r["recall"] for r in positive), len(positive)),
                precision5=ratio(sum(r["precision"] for r in positive), len(positive)),
                mrr=ratio(sum(r["rr"] for r in positive), len(positive)),
                citations=citations, correct=correct, citation_rate=ratio(correct, citations),
                unsupported=unsupported, unsupported_rate=ratio(unsupported, answered),
                abstention_accuracy=ratio(sum(r["abstain"] == (not r["relevant"]) for r in rows), len(rows)),
                false_answers=sum(not r["abstain"] and not r["relevant"] for r in rows),
                false_abstentions=sum(r["abstain"] and bool(r["relevant"]) for r in rows),
                leaks=sum(r["outside_scope"] for r in rows),
                p50=round(statistics.median(timings), 3),
                p95=timings[math.ceil(.95*len(timings))-1])


def project_scope(case):
    # Match backend.api.service.scope, including the distinction between empty and global.
    return None if case["allowed"] is None else {key.upper() for key in case["allowed"]}


def benchmark(index, cases, corpus):
    rng = random.Random(610)
    results = {m: {} for m in METHODS}
    jobs = [(method, case) for method in METHODS for case in cases]
    for _ in range(REPEATS):
        rng.shuffle(jobs)
        for method, case in jobs:
            start = perf_counter_ns()
            hits = retrieve(index, case["question"], allowed_ids=project_scope(case), method=method)
            reply = render_answer(hits[:3])
            elapsed = round((perf_counter_ns()-start)/1e6, 4)
            record = score(case, corpus, hits, reply)
            previous = results[method].setdefault(case["case"], dict(record, ms=[]))
            if previous["ids"] != record["ids"]:
                raise RuntimeError("Non-deterministic ranking")
            previous["ms"].append(elapsed)
    metrics = {}
    for method, cases_by_id in results.items():
        rows = list(cases_by_id.values())
        metrics[method] = {"overall": summarize(rows)}
        for category in sorted({r["category"] for r in rows}):
            metrics[method][category] = summarize([r for r in rows if r["category"] == category])
    return metrics, results


def publish(path, report):
    db = database(path)
    setup(db)
    with db.begin() as conn:
        conn.exec_driver_sql("INSERT INTO evaluations(report) VALUES(?)", (json.dumps(report),))
    db.dispose()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publish", help="SQLite workspace to append measured summary to")
    parser.add_argument("--output", type=Path, default=Path(".depsignal/evaluation"))
    parser.add_argument("--checks", type=Path, default=ROOT / "checks.json")
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(ROOT.resolve()):
        parser.error("Write reruns outside the frozen evaluation directory")
    cases, corpus = load()
    with tempfile.TemporaryDirectory() as tmp:
        db = database(Path(tmp) / "evaluation.sqlite3")
        with db.begin() as conn:
            sql = conn.exec_driver_sql
            sql(UPSERT, [normalize("github", item) for item in corpus.values()])
            regroup(sql)
        idx = Index(db, Path(tmp) / "vectors")
        try:
            stats = idx.refresh()
            idx.embed(["warmup"])
            metrics, details = benchmark(idx, cases, corpus)
        finally:
            idx.client.close()
            db.dispose()
    report = dict(schema="depsignal-v1", mode="evidence_only", groq=None,
                  timestamp=datetime.now(timezone.utc).isoformat(), passages=stats["total"],
                  records=len(corpus), questions=len(cases), repeats=REPEATS, metrics=metrics,
                  model_revision=REVISION, system=platform.platform(), python=platform.python_version(),
                  packages={n: version(n) for n in ("torch", "sentence-transformers", "qdrant-client")},
                  dataset=hashlib.sha256((ROOT / "heldout.json").read_bytes()).hexdigest())
    checks = args.checks
    if checks.exists():
        report["checks"] = json.loads(checks.read_text())
    args.output.mkdir(exist_ok=True, parents=True)
    for name, data in [("summary", report), ("cases", details)]:
        (args.output / f"{name}.json").write_text(json.dumps(data, indent=2, sort_keys=True)+"\n")
    if args.publish:
        publish(args.publish, report)
    for method in METHODS:
        print(method, metrics[method]["overall"])


if __name__ == "__main__":
    main()
