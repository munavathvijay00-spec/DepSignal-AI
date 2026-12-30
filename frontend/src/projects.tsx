import { useState, useEffect } from "react";
import {
  Upload,
  ScanLine,
  Send,
  Sparkles,
  Plus,
  RefreshCw,
} from "lucide-react";
import {
  api,
  date,
  message,
  type Snapshot,
  type Report,
  type Scan,
  type Reply,
} from "./api";
import { Source, Ranges, type Selection } from "./intel";
type Props = { data: Snapshot; pid: string; setPid: (id: string) => void };
type Actions = { refresh: () => Promise<void>; open: (s: Selection) => void };
function Picker({ pid, setPid, data }: Props) {
  return (
    <select
      aria-label="Project"
      value={pid}
      onChange={(e) => setPid(e.target.value)}
    >
      {data.projects.map((p) => (
        <option key={p.id} value={p.id}>
          {p.name}
        </option>
      ))}
    </select>
  );
}
export function Projects(props: Props & Actions) {
  const [name, set] = useState(""),
    [busy, wait] = useState(false),
    [error, fail] = useState("");
  return (
    <>
      <section>
        <h2>Create project</h2>
        <form
          className="flex flex-wrap gap-3 p-5"
          onSubmit={async (e) => {
            e.preventDefault();
            wait(true);
            fail("");
            try {
              const p = await api<{ id: string }>("/projects", { name });
              set("");
              await props.refresh();
              props.setPid(p.id);
            } catch (e) {
              fail(message(e));
            } finally {
              wait(false);
            }
          }}
        >
          <input
            placeholder="Project name"
            aria-label="Project name"
            maxLength={100}
            required
            value={name}
            onChange={(e) => set(e.target.value)}
          />
          <button className="primary" disabled={!name.trim() || busy}>
            <Plus />
            {busy ? "Creating…" : "Create project"}
          </button>
        </form>
        {error && <div role="alert">{error}</div>}
      </section>
      {props.pid ? (
        <Workspace key={props.pid} {...props} />
      ) : (
        <section className="empty">
          Create a project to import your first manifest.
        </section>
      )}
    </>
  );
}
function Workspace(props: Props & Actions) {
  const { pid, data, open, refresh } = props;
  const path = "/projects/" + pid;
  const [history, list] = useState<Scan[]>([]),
    [report, show] = useState<Report | undefined>(data.reports[pid]),
    [file, pick] = useState<File>(),
    [error, fail] = useState(""),
    [note, say] = useState(""),
    [busy, wait] = useState(""),
    [offset, page] = useState(0);
  async function run(action: string, fn: () => Promise<void>) {
    wait(action);
    fail("");
    say("");
    try {
      await fn();
    } catch (e) {
      fail(message(e));
    } finally {
      wait("");
    }
  }
  const latest = data.reports[pid];
  useEffect(() => {
    let active = true;
    api<Scan[]>(path + "/scans?limit=21&offset=" + offset)
      .then((h) => {
        if (active) list(h);
      })
      .catch((e) => {
        if (active) fail(message(e));
      });
    return () => {
      active = false;
    };
  }, [path, latest?.id, offset]);
  return (
    <>
      <section>
        <h2>
          Dependency scan <Picker {...props} />
        </h2>
        <div className="p-5 space-y-4">
          <p>
            requirements.txt or package-lock.json (v2 or v3) · 256 KiB and 100
            dependencies maximum. Import replaces the current manifest.
          </p>
          <div className="flex flex-wrap gap-3">
            <input
              type="file"
              aria-label="Manifest"
              accept=".txt,.json"
              disabled={!!busy}
              onChange={(e) => pick(e.target.files?.[0])}
            />
            <button
              disabled={!file || !!busy}
              onClick={() =>
                run("Importing", async () => {
                  if (!file) return;
                  if (
                    file.size > 262144 ||
                    !["requirements.txt", "package-lock.json"].includes(
                      file.name,
                    )
                  )
                    throw Error(
                      "Choose a supported manifest under the upload limit.",
                    );
                  const form = new FormData();
                  form.append("file", file);
                  const v = await api<{
                    dependencies: number;
                    unresolved: number;
                  }>(path + "/manifest", form);
                  say(
                    v.dependencies +
                      " dependencies imported · " +
                      v.unresolved +
                      " unresolved. Run a new scan to update findings.",
                  );
                })
              }
            >
              <Upload />
              Import
            </button>
            <button
              className="primary"
              disabled={!!busy}
              onClick={() =>
                run("Scanning with OSV", async () => {
                  const r = await api<Report>(path + "/scans", {});
                  show(r);
                  page(0);
                  await refresh();
                  say(
                    "Scan saved. No known match does not guarantee security.",
                  );
                })
              }
            >
              <ScanLine />
              Run scan
            </button>
          </div>
          <p>
            Only pinned package names and versions are sent to OSV. Scans use
            the last imported manifest.
          </p>
          {busy && <p role="status">{busy}…</p>}
          {note && <p role="status">{note}</p>}
          {error && <div role="alert">{error}</div>}
        </div>
      </section>
      <section>
        <h2>
          Scan history
          <select
            aria-label="Scan history"
            value={report?.id || ""}
            disabled={!!busy || !history.length}
            onChange={(e) => {
              const id = e.target.value;
              run("Loading", async () =>
                show(await api<Report>(path + "/scans/" + id)),
              );
            }}
          >
            <option value="" disabled>
              Choose scan
            </option>
            {history.slice(0, 20).map((r) => (
              <option value={r.id} key={r.id}>
                {date(r.created)} · rev {r.revision} · {r.id.slice(0, 6)}
              </option>
            ))}
          </select>
        </h2>
        {(offset > 0 || history.length > 20) && (
          <div className="flex gap-2 p-3">
            <button disabled={!offset} onClick={() => page(offset - 20)}>
              Previous
            </button>
            <button
              disabled={history.length <= 20}
              onClick={() => page(offset + 20)}
            >
              Next
            </button>
          </div>
        )}
        {report ? (
          <>
            <footer>
              Manifest revision {report.revision} · {date(report.created)} ·{" "}
              {report.findings.length} dependencies
            </footer>
            {!report.index_ready && (
              <div role="alert">
                Index unavailable
                <button
                  onClick={() =>
                    run("Indexing", async () => {
                      await api("/index/refresh", {});
                      show({ ...report, index_ready: true });
                    })
                  }
                >
                  Retry index
                </button>
              </div>
            )}
            {report.findings.map((f, i) => (
              <div className="p-5 border-t border-stone-200" key={i}>
                <div className="flex gap-2 flex-wrap items-center">
                  <b>{f.package || "Unparsed entry"}</b>
                  <code>{f.installed_version || f.constraint}</code>
                  <span
                    className={
                      "ml-auto badge " + (f.status === "affected" ? "warn" : "")
                    }
                  >
                    {f.status}
                  </span>
                </div>
                <p>{f.reason}</p>
                <div className="flex flex-wrap gap-2 mt-2">
                  {f.advisories.map((match) => (
                    <button
                      className="link"
                      key={match.advisory_id}
                      onClick={() =>
                        open({
                          id: match.advisory_id,
                          match,
                          dependency: f.package + " " + f.installed_version,
                        })
                      }
                    >
                      {match.advisory_id}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </>
        ) : (
          <div className="empty">No scans for this project.</div>
        )}
      </section>
    </>
  );
}
export function Analyst(props: Props) {
  return props.pid ? (
    <section className="analyst">
      <h2>
        Project evidence
        <Picker {...props} />
      </h2>
      <Conversation
        key={props.pid}
        pid={props.pid}
        ids={[
          ...new Set(
            props.data.reports[props.pid]?.findings.flatMap((f) =>
              f.advisories.map((a) => a.advisory_id),
            ),
          ),
        ].slice(0, 3)}
      />
    </section>
  ) : (
    <section className="empty">
      Create and scan a project to ask questions.
    </section>
  );
}
function Conversation({ pid, ids }: { pid: string; ids: string[] }) {
  const [question, set] = useState(""),
    [reply, show] = useState<Reply>(),
    [groq, toggle] = useState(false),
    [busy, wait] = useState(false),
    [error, fail] = useState("");
  return (
    <div className="studio">
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          wait(true);
          show(undefined);
          fail("");
          try {
            show(
              await api<Reply>("/projects/" + pid + "/ask", {
                question,
                use_groq: groq,
              }),
            );
          } catch (e) {
            fail(message(e));
          } finally {
            wait(false);
          }
        }}
      >
        <div className="studio-title">
          <Sparkles />
          Ask about this project
        </div>
        <textarea
          aria-label="Question"
          rows={3}
          placeholder="Ask about a dependency or enter an advisory ID…"
          value={question}
          maxLength={500}
          onChange={(e) => {
            set(e.target.value);
            show(undefined);
          }}
          disabled={busy}
        />
        <div className="flex items-center justify-between gap-3">
          <select
            aria-label="Answer mode"
            disabled={busy}
            value={groq ? "groq" : "local"}
            onChange={(e) => {
              toggle(e.target.value === "groq");
              show(undefined);
            }}
          >
            <option value="local">Evidence only</option>
            <option value="groq">Groq · optional</option>
          </select>
          <button className="primary" disabled={busy || !question.trim()}>
            {busy ? <RefreshCw className="animate-spin" /> : <Send />}Ask
          </button>
        </div>
        <p>
          {groq
            ? "Only retrieved public excerpts and IDs go to Groq. Unavailable or unverified responses fall back to local evidence."
            : "Local retrieval only. Questions are scoped to the latest scan of this manifest."}
        </p>
        {ids.length > 0 && (
          <div className="prompts">
            <label>Latest scan IDs</label>
            {ids.map((id) => (
              <button
                type="button"
                key={id}
                disabled={busy}
                onClick={() => {
                  set(id);
                  show(undefined);
                }}
              >
                {id}
              </button>
            ))}
          </div>
        )}
      </form>
      <div className="response">
        {error && <div role="alert">{error}</div>}
        {reply ? (
          <div aria-live="polite" className="space-y-4">
            <span className="badge">
              {reply.mode === "groq"
                ? "Groq · verified excerpts"
                : reply.mode === "abstain"
                  ? "No supporting evidence"
                  : groq
                    ? "Evidence only · fallback"
                    : "Evidence only"}
            </span>
            <div className="whitespace-pre-wrap leading-7">{reply.answer}</div>
            {reply.mode === "abstain" && (
              <p>
                Check the project and latest scan, or try an advisory ID from
                its findings.
              </p>
            )}
            {reply.evidence.map((h) => (
              <section key={h.citation.id} className="p-4">
                <Source {...h.citation} label={h.citation.id} />
                <p>{h.excerpt}</p>
                <Ranges items={h.affected} />
              </section>
            ))}
          </div>
        ) : (
          <div className="empty">
            <div className="pearl" aria-hidden="true" /> <h3>Evidence desk</h3>
            {busy
              ? "Retrieving evidence…"
              : "Answers include links to public advisories."}
          </div>
        )}
      </div>
    </div>
  );
}
