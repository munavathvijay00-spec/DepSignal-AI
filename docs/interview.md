# Four-minute interview walkthrough

**0:00–0:40 · Start with a decision.** Run `./scripts/start.sh --demo`
before presenting. Open Projects and choose **Demo · vulnerable**. Ask
whether a package pin falls inside the range for CVE-2018-18074. Show
the 2.19.0 pin, OSV match and the source's 2.20.0 fix.

**0:40–1:30 · Show the boundary.** Switch to **Demo · patched**. The
target advisory drops out, while other findings may remain. Compare
**Demo · unknown**. A range alone cannot establish the installed version.
Explain that OSV matches package versions and the application associates
a fix with its containing interval.

**1:30–2:20 · Follow the evidence.** Ask AI analyst about
`CVE-2018-18074` on the vulnerable project. Open the source citation.
Try `requests authorization header redirect` to exercise hybrid search.
Switch to the patched project and repeat the ID lookup. Explain how the
current manifest revision and latest scan constrain retrieval.

**2:20–3:00 · Show operational behavior.** Open Live intelligence and
refresh GitHub PyPI. Compare last success and changed records. Explain
why repeating a checkpoint handles timestamp ties, how content hashes
avoid rewriting unchanged rows and how withdrawn rows leave the index.
The dashboard reports source health, not a guarantee of upstream completeness.

**3:00–4:00 · Defend the tradeoff.** In Evaluation compare hybrid recall
with BM25 latency. Explain the shared exact-ID shortcut and show the semantic
slice. Highlight the extra Astro citation on Q33 and ten missed answerable
questions. A future development set could guide relevance calibration.
The existing test set stays frozen.

## Résumé bullets

- Built a local dependency advisory platform with FastAPI, React, SQLite FTS5 and Qdrant, integrating OSV and GitHub feeds with project-scoped, source-cited answers.
- Evaluated BM25, vector and hybrid retrieval on 69 frozen questions over 100 advisories, measuring 80.0% hybrid Recall@5 versus 42.7% for BM25 and recording 50 valid hybrid citations out of 51.

[Measured results and limitations](../backend/evaluation/README.md)
