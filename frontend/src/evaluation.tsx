import { useEffect, useState } from "react";
import {
  BarChart3,
  Clock3,
  Database,
  FileQuestion,
  RefreshCw,
} from "lucide-react";
import { api, date, message } from "./api";

type Scores = {
  n: number;
  answerable: number;
  answered: number;
  recall5: number | null;
  precision5: number | null;
  mrr: number | null;
  correct: number;
  citations: number;
  unsupported: number;
  abstention_accuracy: number;
  false_answers: number;
  false_abstentions: number;
  leaks: number;
  p50: number;
  p95: number;
};
type Report = {
  schema: string;
  timestamp: string;
  dataset: string;
  questions: number;
  records: number;
  passages: number;
  repeats: number;
  mode: string;
  metrics: Record<string, Record<string, Scores>>;
  checks?: {
    checked: string;
    scanner: {
      version: string;
      expected: string;
      observed: string;
      overall: string;
    }[];
    ingestion: {
      records: number;
      canonical: number;
      duplicates: number;
      feeds: {
        first: { feed: string; seen: number };
        repeat: { changed: number };
        health: { last_success: string; stale: boolean };
      }[];
    };
  };
};
const percent = (value: number | null) =>
  value === null ? "—" : (value * 100).toFixed(1) + "%";
const methods = [
  ["bm25", "BM25", "#8aa5ff"],
  ["vector", "Vector", "#b49af6"],
  ["hybrid", "Hybrid", "#49dce6"],
];
export function Evaluation() {
  const [reports, set] = useState<Report[]>(),
    [selected, choose] = useState(0),
    [group, filter] = useState("overall"),
    [error, fail] = useState("");
  async function load() {
    fail("");
    set(undefined);
    choose(0);
    filter("overall");
    try {
      set(
        (await api<Report[]>("/evaluations")).filter(
          (r) => r.schema === "depsignal-v1" && r.mode === "evidence_only",
        ),
      );
    } catch (e) {
      fail(message(e));
    }
  }
  useEffect(() => {
    load();
  }, []);
  const report = reports?.[selected];
  const checks = report?.checks;
  if (error)
    return (
      <div role="alert">
        {error}
        <button onClick={load}>Retry</button>
      </div>
    );
  if (!report)
    return (
      <section className="empty">
        <BarChart3 />
        {reports ? (
          <>
            <b>No published benchmark runs</b>
            <code>
              python -m backend.evaluation.run --publish depsignal.sqlite3
            </code>
            <button onClick={load}>Reload</button>
          </>
        ) : (
          "Loading evaluation runs…"
        )}
      </section>
    );
  const metrics = report.metrics;
  const sample = metrics.hybrid[group];
  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <span className="badge good">Evidence only</span>
        <span className="badge">Live Groq · not evaluated</span>
        <select
          className="ml-auto"
          aria-label="Evaluation run"
          value={selected}
          onChange={(e) => {
            choose(Number(e.target.value));
            filter("overall");
          }}
        >
          {reports?.map((r, i) => (
            <option key={i} value={i}>
              {date(r.timestamp)}
            </option>
          ))}
        </select>
        <button aria-label="Reload reports" onClick={load}>
          <RefreshCw />
        </button>
      </div>
      <div className="grid sm:grid-cols-3 gap-4">
        {(
          [
            ["Held-out questions", report.questions, FileQuestion],
            ["Advisories", report.records, Database],
            ["Passages", report.passages, BarChart3],
          ] as const
        ).map(([label, value, Icon]) => (
          <section className="metric" key={label}>
            <div className="flex justify-between items-center">
              {label}
              <Icon />
            </div>
            <strong>{value}</strong>
          </section>
        ))}
      </div>
      <section>
        <h2>
          Retrieval comparison
          <select
            aria-label="Question category"
            value={group}
            onChange={(e) => filter(e.target.value)}
          >
            {Object.keys(metrics.hybrid).map((k) => (
              <option value={k} key={k}>
                {k === "overall"
                  ? "All questions"
                  : k[0].toUpperCase() + k.slice(1)}
              </option>
            ))}
          </select>
        </h2>
        <div className="grid md:grid-cols-3 gap-6 p-5">
          {(["recall5", "precision5", "mrr"] as const).map((key, k) => (
            <div key={key}>
              <b>{["Recall@5", "Precision@5", "MRR@5"][k]}</b>
              {methods.map(([method, title, color]) => {
                const value = metrics[method][group][key];
                return (
                  <div key={method} className="mt-4">
                    <div className="flex justify-between">
                      <small>{title}</small>
                      <code>
                        {key === "mrr"
                          ? (value?.toFixed(3) ?? "—")
                          : percent(value)}
                      </code>
                    </div>
                    <div className="h-2 rounded bg-slate-800">
                      <div
                        className="h-full rounded"
                        style={{
                          width: percent(value ?? 0),
                          background: color,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ))}
        </div>
        <footer>
          {sample.answerable} answerable of {sample.n} questions · Precision
          uses five slots even when fewer hits pass the threshold. Exact IDs
          bypass ranking. A dash means no eligible cases.
        </footer>
      </section>
      <section>
        <h2>
          Answer quality & latency
          <Clock3 />
        </h2>
        <div className="overflow-x-auto">
          <table className="results">
            <thead>
              <tr>
                {[
                  "Method",
                  "Valid citations",
                  "Unsupported",
                  "Abstention accuracy",
                  "Missed answers",
                  "False answers",
                  "Scope leaks",
                  "p50",
                  "p95",
                ].map((v) => (
                  <th key={v}>{v}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {methods.map(([m, name, c]) => {
                const v = metrics[m][group];
                return (
                  <tr key={m}>
                    <td style={{ color: c }}>{name}</td>
                    <td>
                      {v.citations ? v.correct + " / " + v.citations : "—"}
                    </td>
                    <td>
                      {v.answered ? v.unsupported + " / " + v.answered : "—"}
                    </td>
                    <td>{percent(v.abstention_accuracy)}</td>
                    <td>{v.false_abstentions}</td>
                    <td>{v.false_answers}</td>
                    <td>{v.leaks}</td>
                    <td>{v.p50.toFixed(2)} ms</td>
                    <td>{v.p95.toFixed(2)} ms</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <footer>
          Valid citations require the expected ID, URL and supporting summary.
          Unsupported counts include answers with any irrelevant citation. Warm
          local latency includes retrieval and evidence rendering over{" "}
          {report.repeats} passes.
        </footer>
      </section>
      {checks && (
        <div className="grid lg:grid-cols-2 gap-4">
          <section>
            <h2>Scanner · CVE-2018-18074</h2>
            {checks.scanner.map((r) => (
              <div className="row" key={r.version}>
                <code className="grow">requests {r.version}</code>
                <span>{r.observed}</span>
                <span
                  className={
                    "badge " + (r.expected === r.observed ? "good" : "warn")
                  }
                >
                  {r.expected === r.observed ? "Expected" : "Mismatch"}
                </span>
              </div>
            ))}
            <footer>
              Advisory-specific results only. Other vulnerabilities may apply.
              <br />
              Checked {date(checks.checked)}
            </footer>
          </section>
          <section>
            <h2>Ingestion verification</h2>
            {checks.ingestion.feeds.map((f) => (
              <div key={f.first.feed} className="row">
                <span className="grow">
                  {f.first.feed}
                  <small>{date(f.health.last_success)}</small>
                </span>
                <span>
                  {f.first.seen} seen · {f.repeat.changed} changed on repeat
                </span>
              </div>
            ))}
            <footer>
              {checks.ingestion.records} records · {checks.ingestion.canonical}{" "}
              canonical groups · {checks.ingestion.duplicates} duplicate source
              IDs. Snapshot at check time.
            </footer>
          </section>
        </div>
      )}
      <p>
        Frozen sample · SHA-256 <code>{report.dataset.slice(0, 16)}…</code> ·
        Independent AI review. Results apply to this corpus and environment.
      </p>
    </>
  );
}
