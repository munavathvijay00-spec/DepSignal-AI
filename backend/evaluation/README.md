# DepSignal evaluation · frozen benchmark v1

## Reproduce

Run from the repository root in the Python environment described in
[the API guide](../api/README.md). The recorded environment is in
[summary.json](results/summary.json). Cache the pinned MiniLM model first
using the [retrieval guide](../retrieval/README.md).

```sh
python -m pip install -r backend/requirements-dev.txt
# Optional live verification. Writes .depsignal/live-checks.json, using only public feeds.
python -m backend.evaluation.checks
# Offline evaluation in an isolated temporary database and Qdrant directory.
HF_HUB_OFFLINE=1 python -m backend.evaluation.run --output /tmp/depsignal-run --publish depsignal.sqlite3
```

Without --output the command writes to .depsignal/evaluation/. To attach new live checks pass --checks .depsignal/live-checks.json.
Without --publish it leaves workspace data untouched. Publishing appends the measured
summary to the existing evaluations table. Open Evaluation in the local dashboard
and reload reports. The script attaches the saved scanner and feed checks with
their own timestamps. It never sends questions to a generation service.

## Provenance and review

The corpus is a selected field export of the 100 Phase 3 GitHub-reviewed
advisories from the 2023–2024 publication window, with 50 results requested per
ecosystem (pip and npm). Source: [GitHub Advisory Database](https://github.com/advisories),
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each record retains its
original html_url. This is a convenience sample. Summaries and descriptions
are untrusted data. The benchmark consists of original questions mapped to
source IDs and quoted summary anchors or an explicit absence reason.

A second AI agent reviewed all 69 questions against the corpus independently
of retrieval results. The review is in review.json. Q16 and Q19 were narrowed
to match available evidence before freezing. Q43 has three distinct answers
with identical summaries. No human adjudication was performed. Commit 254de70
froze the inputs before evaluation. SHA-256 checks run before each experiment.
No thresholds were tuned. A preliminary run passed mixed-case project IDs,
unlike the API. That run was invalidated. The corrected harness mirrors the
API's uppercase scope and reran every method. No labels or gates changed.
Do not use this now-observed set to tune and then claim unseen test performance.

## Protocol

- 10 exact, 31 semantic, 8 ambiguous, 10 unanswerable and 10 scoped questions.
  Of 69 cases, 55 have relevant records. Four scoped questions require refusal.
  The scope is a synthetic project allowlist over real records. The API tests
  separately check real project boundaries. Scope leakage counts questions
  returning at least one out-of-scope ID.
- Same 187 passages, active records, project filters, named-package filter and
  direct ID shortcut in every arm. Exact lookups bypass ranking, which raises
  overall scores. See per-category breakdowns. SQLite BM25 uses the existing
  lexical overlap gate (0.60), Qdrant vector-only uses cosine similarity (0.62),
  and hybrid uses reciprocal rank fusion (k=60) and either gate. This compares
  end-to-end retrieval policies, including filtering, not raw rankers.
- Macro Recall@5 averages relevant hits / expected IDs over answerable cases.
  Precision@5 divides by five even if fewer results are returned. MRR@5 uses
  the reciprocal rank of the first relevant hit, zero for misses. A single
  relevant record limits Precision@5 to 0.2 for that case.
- The production evidence renderer receives at most three hits. A citation must
  match a gold ID, its exact source URL and its quoted summary in the answer.
  Unsupported counts any answered case with an invalid or irrelevant citation
  or a line outside the cited summaries and recorded ranges/patches. This strict
  automated check measures evidence relevance and text fidelity, not full
  semantic entailment or completeness. Abstention accuracy measures whether
  returning an answer versus abstaining matches the presence of gold evidence.
- Three seeded shuffled passes (seed 610), one warmup embedding, single process,
  207 timings per method. Ranking stability is checked across passes. Local
  wall time includes retrieval and rendering. It excludes indexing, startup,
  scoring, UI and network costs. p50 uses median and p95 uses nearest rank.
  Timings vary by machine. Repeated timings do not increase the sample size.

## Observed evidence-only results

| Method | Recall@5 | Precision@5 | MRR@5 | Valid citations | Unsupported / answered | Abstention accuracy | p50 / p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| BM25 | 42.7% | 9.8% | .436 | 27/28 | 1/24 | 55.1% | 1.04 / 1.83 |
| Vector | 72.7% | 15.6% | .745 | 43/43 | 0/41 | 79.7% | 3.92 / 5.16 |
| Hybrid | 80.0% | 18.2% | .818 | 50/51 | 1/45 | 85.5% | 4.01 / 5.60 |

Hybrid missed 10 answerable questions. On Q33, an unrelated Astro middleware
advisory appeared alongside the relevant source-map disclosure. Hybrid semantic
recall was 77.4% and ambiguous recall was 62.5%. No scoped escapes were observed
in these cases. This small, source-derived set does not establish general
accuracy or isolation guarantees. Live Groq was not evaluated. See
[cases.json](results/cases.json) for ranked IDs, evidence-only answers, URLs,
individual timings and errors.

## Operational checks

[checks.json](checks.json) records requests 2.19.0 affected by CVE-2018-18074,
2.20.0 patched for that specific advisory but still affected by other issues,
and an unresolved >=2 constraint as unknown. These are focused boundary cases,
not a population estimate of scanner accuracy.

Two incremental passes over each public feed used an isolated SQLite database
and a 24-hour initial window. The first pass stored 242 records in 164 alias
groups. Each repeat changed zero records. No duplicate source/ID pairs remained.
All four source health checks were fresh at observation time. This verifies
successful synchronization and checkpoint replay, not upstream completeness
or time from initial vulnerability disclosure. Future live checks may differ.
