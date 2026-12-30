import { bands, severity } from "./severity";
import { useEffect, useRef, useState } from "react";
import {
  X,
  ChevronRight,
  ExternalLink,
  RefreshCw,
  Search,
  Radio,
} from "lucide-react";
import {
  api,
  date,
  message,
  type Snapshot,
  type Entry,
  type Match,
  type Affected,
  type Detail,
} from "./api";
export type Selection = { id: string; match?: Match; dependency?: string };
type Open = { open: (s: Selection) => void };
export function Source({ url, label }: { url: string; label?: string }) {
  try {
    const link = new URL(url);
    if (link.protocol === "https:")
      return (
        <a href={link.href} target="_blank" rel="noopener noreferrer">
          {label || link.hostname}
          <ExternalLink />
        </a>
      );
  } catch {}
  return null;
}
export function Ranges({ items }: { items: Affected[] }) {
  return (
    <>
      {items.map((item, i) => (
        <div className="range" key={i}>
          <b>{item.package?.name}</b> {item.package?.ecosystem}
          {item.vulnerable_version_range && (
            <p>Affected: {item.vulnerable_version_range}</p>
          )}
          {item.first_patched_version && (
            <p>First patched: {item.first_patched_version}</p>
          )}
          {item.ranges?.map((r, k) => (
            <p key={k}>
              {r.type} ·{" "}
              {r.events
                .flatMap((e) => Object.entries(e).map(([a, v]) => a + " " + v))
                .join(" → ")}
            </p>
          ))}
          {!!item.versions?.length && (
            <details>
              <summary>Listed versions ({item.versions.length})</summary>
              {item.versions.join(", ")}
            </details>
          )}
        </div>
      ))}
    </>
  );
}
export function Drawer({
  selection: { id, match, dependency },
  close,
}: {
  selection: Selection;
  close: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [records, set] = useState<Detail[]>(),
    [error, fail] = useState("");
  useEffect(() => {
    const dlg = ref.current!;
    dlg.showModal();
    api<Detail[]>("/advisories/" + encodeURIComponent(id))
      .then(set)
      .catch((e) => fail(message(e)));
    return () => dlg.close();
  }, [id]);
  return (
    <dialog ref={ref} onCancel={close} aria-label="Advisory details">
      <h2>
        {id}
        <button aria-label="Close details" onClick={close}>
          <X />
        </button>
      </h2>
      {match && (
        <section className="p-4">
          <label>Scan evidence</label>
          <h3>{dependency}</h3>
          <p>
            Range-specific fixes:{" "}
            {match.fixed_versions.join(", ") || "None reported"}
          </p>
        </section>
      )}
      {error ? (
        <div role="alert">{error}</div>
      ) : !records ? (
        <p>Loading evidence…</p>
      ) : (
        records.map((r, n) => {
          const key = r.ghsa_id || r.id || id;
          return (
            <div key={n} className="space-y-4 py-5">
              <div className="flex gap-2 flex-wrap">
                <Source
                  label={key}
                  url={
                    (r.ghsa_id
                      ? "https://github.com/advisories/"
                      : "https://osv.dev/vulnerability/") + key
                  }
                />
                {(r.aliases || r.identifiers?.map((a) => a.value) || [])
                  .filter((a) => a !== key)
                  .map((a) => (
                    <code key={a}>{a}</code>
                  ))}
              </div>
              <h3>{r.summary || key}</h3>
              <p className="whitespace-pre-wrap">
                {r.details || r.description}
              </p>
              <label>Affected versions & remediation</label>
              <Ranges items={r.affected || r.vulnerabilities || []} />
              <label>Source links</label>
              <div className="flex flex-wrap gap-3">
                {(r.references || match?.references || []).map((v, i) => (
                  <Source key={i} url={typeof v === "string" ? v : v.url} />
                ))}
              </div>
            </div>
          );
        })
      )}
    </dialog>
  );
}
export function Feed({ entries, open }: { entries: Entry[] } & Open) {
  return entries.length ? (
    <div className="feed">
      <div className="feed-heading" aria-hidden="true">
        <span>Advisory</span>
        <span>Source</span>
        <span>Updated</span>
      </div>
      {entries.map((e) => (
        <button
          key={e.source + e.id}
          className="row advisory"
          onClick={() => open({ id: e.id })}
        >
          <span className="summary">
            <code>{e.id}</code>
            <b>{e.summary || e.canonical}</b>
          </span>
          <span className="source">
            {e.source === "github" ? "GitHub" : "OSV"}
          </span>
          <time dateTime={e.modified}>{date(e.modified)}</time>
          <ChevronRight />
        </button>
      ))}
    </div>
  ) : (
    <div className="empty">
      No matching advisories. Sync a source or run a scan.
    </div>
  );
}
function Catalog({ open }: Open) {
  const [q, setQ] = useState(""),
    [offset, page] = useState(0),
    [entries, set] = useState<Entry[]>(),
    [error, fail] = useState("");
  useEffect(() => {
    let live = true;
    set(undefined);
    fail("");
    const timer = setTimeout(
      () =>
        api<Entry[]>(
          "/advisories?limit=21&offset=" +
            offset +
            "&q=" +
            encodeURIComponent(q.trim()),
        )
          .then((r) => {
            if (live) set(r);
          })
          .catch((e) => {
            if (live) fail(message(e));
          }),
      200,
    );
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [q, offset]);
  return (
    <section>
      <h2>Advisory feed</h2>
      <div className="search">
        <Search />
        <input
          type="search"
          aria-label="Search advisories"
          maxLength={100}
          placeholder="Search CVE, GHSA or summary"
          value={q}
          onChange={(e) => {
            page(0);
            setQ(e.target.value);
          }}
        />
      </div>
      {error ? (
        <div role="alert">{error}</div>
      ) : entries ? (
        <Feed open={open} entries={entries.slice(0, 20)} />
      ) : (
        <p className="p-5">Loading advisories…</p>
      )}
      <footer className="flex items-center gap-3">
        Page {offset / 20 + 1}
        <button
          className="ml-auto"
          disabled={!offset}
          onClick={() => page(offset - 20)}
        >
          Previous
        </button>
        <button
          disabled={!entries || entries.length <= 20}
          onClick={() => page(offset + 20)}
        >
          Next
        </button>
      </footer>
    </section>
  );
}
export function Explorer({ data, open }: { data: Snapshot } & Open) {
  const [pid, select] = useState("");
  const matches = data.projects
    .filter((p) => !pid || pid === p.id)
    .flatMap(
      (p) =>
        data.reports[p.id]?.findings.flatMap((f) =>
          f.advisories.map((match) => ({
            match,
            dependency: f.package + " " + f.installed_version,
            project: p.name,
          })),
        ) || [],
    );
  return (
    <>
      <section>
        <h2>
          Latest scan matches
          <select
            aria-label="Filter by project"
            value={pid}
            onChange={(e) => select(e.target.value)}
          >
            <option value="">All projects</option>
            {data.projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </h2>
        <div className="max-h-80 overflow-auto">
          {matches.length ? (
            matches.map(({ match, project, dependency }, i) => (
              <button
                className="row"
                key={i}
                onClick={() =>
                  open({ id: match.advisory_id, dependency, match })
                }
              >
                <span className="grow">
                  <code>{match.advisory_id}</code>
                  <small>
                    {project} · {dependency} ·{" "}
                    <span className={"level level-" + severity(match)}>
                      {bands[severity(match)]}
                    </span>
                  </small>
                </span>
                <span className="badge">
                  {match.fixed_versions.length
                    ? "Fix: " + match.fixed_versions.join(", ")
                    : "No known fix"}
                </span>
                <ChevronRight />
              </button>
            ))
          ) : (
            <p className="p-5">
              No affected dependencies in the selected scan history.
            </p>
          )}
        </div>
      </section>
      <Catalog key={data.feed[0]?.modified} open={open} />
    </>
  );
}
export function Intelligence({
  data,
  refresh,
  open,
}: { data: Snapshot; refresh: () => Promise<void> } & Open) {
  const [busy, set] = useState(""),
    [note, notify] = useState(""),
    [error, fail] = useState(""),
    [version, bump] = useState(0);
  async function sync(feed: string) {
    set(feed);
    notify("");
    fail("");
    const [source, ecosystem] = feed.split("/");
    try {
      const r = await api<{
        seen: number;
        changed: number;
        index: object | null;
      }>("/sync", { source, ecosystem });
      notify(
        feed +
          " · " +
          r.seen +
          " checked, " +
          r.changed +
          " changed." +
          (r.index ? "" : " Index unavailable."),
      );
    } catch (e) {
      fail(message(e));
    } finally {
      await refresh();
      bump((n) => n + 1);
      set("");
    }
  }
  return (
    <>
      <section>
        <h2>
          Source health <Radio />
        </h2>
        {Object.entries(data.health).map(([key, v]) => (
          <div className="row" key={key}>
            <span className="grow">
              <b>
                {key.replace("github/", "GitHub · ").replace("osv/", "OSV · ")}
              </b>
              <small>Last sync · {date(v.last_success)}</small>
            </span>
            <span className={"badge " + (v.stale ? "warn" : "good")}>
              {v.error
                ? "Failed"
                : !v.last_success
                  ? "Not synced"
                  : v.stale
                    ? "Stale"
                    : "Fresh"}
            </span>
            <button
              disabled={!!busy}
              aria-label={"Sync " + key}
              onClick={() => sync(key)}
            >
              <RefreshCw className={busy === key ? "animate-spin" : ""} />
              {busy === key ? "Syncing" : "Sync"}
            </button>
          </div>
        ))}
        {note && <footer role="status">{note}</footer>}
        {error && <div role="alert">{error}</div>}
      </section>
      <Catalog key={version} open={open} />
    </>
  );
}
