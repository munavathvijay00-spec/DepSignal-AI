from copy import deepcopy
from backend.evaluation.run import load, score, summarize
from backend.retrieval.search import render_answer


def test_frozen_cases():
    cases, corpus = load()
    assert len(cases) == len({c["case"] for c in cases}) == 69
    assert len(corpus) == 100
    assert {c["category"] for c in cases} == {"exact", "semantic", "ambiguous", "unanswerable", "project"}
    assert all(bool(c["expected"]) != bool(c["absence"]) for c in cases)


def test_scoring():
    cases, corpus = load()
    c = next(c for c in cases if len(c["expected"]) == 2)
    key = next(iter(c["expected"]))
    hit = dict(citation=dict(id=key, url=corpus[key]["html_url"]),
               summary=corpus[key]["summary"], affected=corpus[key]["vulnerabilities"])
    wrong = dict(hit, citation=dict(id="OTHER", url="https://example.org"))
    result = render_answer([hit])
    scored = score(c, corpus, [wrong, hit], result)
    assert (scored["recall"], scored["precision"], scored["rr"]) == (.5, .2, .5)
    assert not scored["unsupported"]
    forged = deepcopy(result)
    forged["evidence"][0]["citation"]["url"] = "https://example.org"
    assert score(c, corpus, [hit], forged)["correct"] == 0
    assert score(c, corpus, [hit], dict(result, answer=result["answer"]+"\nInvented"))["unsupported"]
    negative = next(r for r in cases if r["allowed"] == [])
    assert score(negative, corpus, [hit], result)["outside_scope"]
    abstained = score(negative, corpus, [], render_answer([]))
    summary = summarize([dict(abstained, ms=[1, 2, 3])])
    assert summary["recall5"] is None and summary["citation_rate"] is None
    assert summary["p50"] == 2 and summary["p95"] == 3
    assert summary["false_answers"] == 0 and summary["abstention_accuracy"] == 1


def test_scope_matches_api_normalization():
    from backend.evaluation.run import project_scope
    assert project_scope({"allowed": None}) is None
    assert project_scope({"allowed": []}) == set()
    assert project_scope({"allowed": ["GHSA-abcd"]}) == {"GHSA-ABCD"}
