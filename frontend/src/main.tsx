import { Evaluation } from "./evaluation";
import { useEffect, useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  BarChart3,
  LayoutDashboard,
  FolderKanban,
  ShieldAlert,
  Sparkles,
  Radio,
  Activity,
  RefreshCw,
  ChevronRight,
  Server,
  Menu,
  X,
  Plus,
  Box,
  TriangleAlert,
  ArrowUpRight,
  Database,
  ScanLine,
} from "lucide-react";
import { bands, colors, severity } from "./severity";
import { snapshot, message, date, type Snapshot } from "./api";
import { Projects, Analyst } from "./projects";
import { Explorer, Intelligence, Feed, Drawer, type Selection } from "./intel";
import "@fontsource-variable/inter";
import "@fontsource/jetbrains-mono/latin-400.css";
import "./style.css";

const pages = [
  "Overview",
  "Projects",
  "Vulnerabilities",
  "AI analyst",
  "Live intelligence",
  "Evaluation",
];
const titles = [
  "Security overview",
  "Projects",
  "Vulnerability explorer",
  "AI analyst",
  "Live intelligence",
  "Evaluation",
];
const descriptions = [
  "The latest scan from each project in your workspace.",
  "Manage manifests, scan dependencies and review previous results.",
  "Search local advisories and inspect evidence from project scans.",
  "Ask about findings from the current project scan.",
  "Monitor public advisory sources and update the local index.",
  "Compare retrieval quality, evidence support and response times on held-out questions.",
];
const icons = [
  LayoutDashboard,
  FolderKanban,
  ShieldAlert,
  Sparkles,
  Radio,
  BarChart3,
];
function Overview({
  data,
  go,
  open,
}: {
  data: Snapshot;
  go: (n: number, id?: string) => void;
  open: (v: Selection) => void;
}) {
  const reports = Object.values(data.reports),
    rows = reports.flatMap((r) => r.findings);
  const matches = rows.flatMap((f) => f.advisories);
  const counts = bands.map(() => 0);
  matches.forEach((m) => counts[severity(m)]++);
  let offset = 0;
  const feeds = Object.values(data.health);
  const metrics = [
    [
      "Projects",
      data.projects.length,
      reports.length + " scanned",
      FolderKanban,
      "#4ed9ed",
    ],
    [
      "Dependencies",
      rows.length,
      rows.filter((f) => f.status === "unknown").length +
        " unresolved or unknown",
      Box,
      "#99caff",
    ],
    [
      "Affected",
      rows.filter((f) => f.status === "affected").length,
      matches.length + " advisory matches",
      TriangleAlert,
      "#ff9676",
    ],
    [
      "Fresh feeds",
      feeds.filter((f) => !f.stale).length + " / " + feeds.length,
      feeds.filter((f) => f.stale).length + " stale or pending",
      Radio,
      "#67e6dc",
    ],
  ] as const;
  const sorted = data.projects
    .filter((p) => data.reports[p.id])
    .sort((a, b) =>
      data.reports[b.id].created.localeCompare(data.reports[a.id].created),
    );
  return (
    <>
      <div className="overview-metrics grid grid-cols-2 xl:grid-cols-4 gap-3 lg:gap-4">
        {metrics.map(([title, value, sub, Icon, color]) => (
          <section className="metric" key={title}>
            <div className="flex items-center justify-between">
              {title}
              <span style={{ color, backgroundColor: color + "15" }}>
                <Icon />
              </span>
            </div>
            <strong>{value}</strong>
            <small>{sub}</small>
          </section>
        ))}
      </div>
      <div className="grid lg:grid-cols-2 gap-4">
        <section>
          <h2>
            Severity distribution
            <button className="link" onClick={() => go(2)}>
              Explore <ArrowUpRight />
            </button>
          </h2>
          <div className="distribution">
            <div className="severity-chart">
              <svg viewBox="0 0 120 120" aria-hidden="true">
                <circle cx="60" cy="60" r="49" stroke="#204965" />
                {counts.map((n, i) => {
                  const length = (100 * n) / (matches.length || 1),
                    start = offset;
                  offset += length;
                  return n ? (
                    <circle
                      key={i}
                      cx="60"
                      cy="60"
                      r="49"
                      pathLength="100"
                      stroke={colors[i]}
                      strokeDasharray={Math.max(0.15, length - 0.65) + " 100"}
                      strokeDashoffset={-start}
                    />
                  ) : null;
                })}
              </svg>
              <div>
                <strong>{matches.length}</strong>
                <small>Matches</small>
              </div>
            </div>
            <div className="flex-1">
              {bands.map((b, i) => (
                <div className="legend" key={b}>
                  <i style={{ background: colors[i] }} />
                  {b}
                  <b className="ml-auto">{counts[i]}</b>
                </div>
              ))}
            </div>
          </div>
          <footer>
            Counts include source aliases.{" "}
            {matches.length
              ? "Highest available severity per match."
              : "No advisory matches to classify."}
          </footer>
        </section>
        <section>
          <h2>
            Project activity
            <button className="link" onClick={() => go(1)}>
              Projects <ArrowUpRight />
            </button>
          </h2>
          {sorted.length ? (
            sorted.slice(0, 5).map((p) => {
              const r = data.reports[p.id];
              const n = r.findings.filter(
                (f) => f.status === "affected",
              ).length;
              return (
                <button className="row" key={p.id} onClick={() => go(1, p.id)}>
                  <FolderKanban />
                  <span className="grow min-w-0">
                    <b>{p.name}</b>
                    <small>{date(r.created)}</small>
                  </span>
                  <span className={n ? "badge warn" : "badge"}>
                    {n} affected
                  </span>
                  <ChevronRight />
                </button>
              );
            })
          ) : (
            <div className="empty">
              <ScanLine />
              <b>No scans yet</b>
              <p>Import a manifest to see dependency findings.</p>
              <button onClick={() => go(1)}>
                Open projects <ChevronRight />
              </button>
            </div>
          )}
        </section>
      </div>
      <section>
        <h2>
          Latest advisories
          <button className="link" onClick={() => go(4)}>
            View intelligence <ArrowUpRight />
          </button>
        </h2>
        <Feed entries={data.feed} open={open} />
      </section>
    </>
  );
}

function App() {
  const [page, setPage] = useState(0),
    [pid, setPid] = useState(""),
    [menu, setMenu] = useState(false);
  const [data, setData] = useState<Snapshot>(),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(false);
  const [detail, open] = useState<Selection | null>(null);
  const generation = useRef(0);
  async function refresh() {
    const n = ++generation.current;
    setLoading(true);
    try {
      const d = await snapshot();
      if (n === generation.current) {
        setData(d);
        setError("");
        setPid((id) =>
          d.projects.some((p) => p.id === id) ? id : d.projects[0]?.id || "",
        );
      }
    } catch (e) {
      if (n === generation.current) setError(message(e));
    } finally {
      if (n === generation.current) setLoading(false);
    }
  }
  useEffect(() => {
    refresh();
    window.addEventListener("online", refresh);
    return () => window.removeEventListener("online", refresh);
  }, []);
  function go(n: number, id?: string) {
    setPage(n);
    setMenu(false);
    if (id) setPid(id);
    window.scrollTo(0, 0);
  }
  return (
    <>
      <div className="ocean" aria-hidden="true" />
      <a className="skip" href="#main">
        Skip navigation
      </a>
      {menu && (
        <button
          aria-label="Close navigation"
          className="shade"
          onClick={() => setMenu(false)}
        />
      )}
      <aside className={menu ? "shown" : ""}>
        <div className="brand">
          <svg
            viewBox="0 0 40 42"
            fill="none"
            stroke="currentColor"
            strokeWidth="3"
          >
            <path d="M4 18V9L20 3l16 6v9M5 25q3 9 15 14 12-5 15-14" />
            <path d="M0 21h12l4-8 7 15 4-7h13" />
          </svg>
          DepSignal <em>AI</em>
          <button
            className="mobile"
            onClick={() => setMenu(false)}
            aria-label="Close menu"
          >
            <X />
          </button>
        </div>
        <label>Workspace</label>
        <nav>
          {pages.map((p, i) => {
            const Icon = icons[i];
            return (
              <button
                key={p}
                aria-current={page === i ? "page" : undefined}
                onClick={() => go(i)}
              >
                <Icon />
                {p}
              </button>
            );
          })}
        </nav>
        <div className="mt-auto local">
          <Server />
          <div>
            Local workspace<small>SQLite · Qdrant</small>
          </div>
        </div>
      </aside>
      <main id="main">
        <header>
          <button
            className="mobile"
            onClick={() => setMenu(true)}
            aria-label="Open menu"
          >
            <Menu />
          </button>
          <span className="hidden sm:inline">Workspace</span>
          <ChevronRight className="hidden sm:inline" />
          <b>{pages[page]}</b>
          <span className={"status ml-auto " + (error ? "warn" : "")}>
            <i />
            {loading ? "Checking" : error ? "Disconnected" : "API connected"}
          </span>
          <button
            aria-label="Refresh workspace"
            title="Refresh workspace"
            disabled={loading}
            onClick={refresh}
          >
            <RefreshCw className={loading ? "animate-spin" : ""} />
          </button>
        </header>
        <article>
          <div className="heading">
            <div>
              <h1>{titles[page]}</h1>
              <p>{descriptions[page]}</p>
            </div>
            {page === 0 && (
              <button className="primary" onClick={() => go(1)}>
                <Plus />
                New project
              </button>
            )}
          </div>
          {error && (
            <div role="alert">
              {error} {data && "Showing the last loaded snapshot."}
              <button onClick={refresh}>Retry</button>
            </div>
          )}
          {!data && !error && (
            <section className="empty">
              <Activity className="animate-pulse" />
              Loading local workspace…
            </section>
          )}
          {data &&
            [
              <Overview data={data} go={go} open={open} />,
              <Projects {...{ data, pid, setPid, refresh, open }} />,
              <Explorer {...{ data, open }} />,
              <Analyst {...{ data, pid, setPid }} />,
              <Intelligence {...{ data, refresh, open }} />,
              <Evaluation />,
            ][page]}
          {!data && error && (
            <section className="empty">
              <Database />
              Start FastAPI on 127.0.0.1:8000 to reconnect.
            </section>
          )}
        </article>
      </main>
      {detail && (
        <Drawer key={detail.id} selection={detail} close={() => open(null)} />
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
