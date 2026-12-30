export interface Project {
  id: string;
  name: string;
}
export interface Scan {
  id: string;
  created: string;
  revision: number;
}
export interface Match {
  advisory_id: string;
  severity: string | { score: string }[];
  fixed_versions: string[];
  references: string[];
}
export interface Finding {
  package: string | null;
  installed_version: string | null;
  ecosystem: string;
  status: string;
  reason?: string;
  constraint?: string;
  advisories: Match[];
}
export interface Report extends Scan {
  findings: Finding[];
  index_ready: boolean;
}
export interface Health {
  last_success: string | null;
  error: string | null;
  stale: boolean;
}
export interface Entry {
  source: string;
  id: string;
  canonical: string;
  modified: string;
  summary: string | null;
}
export interface Affected {
  package?: { name: string; ecosystem: string };
  versions?: string[];
  ranges?: { type: string; events: Record<string, string>[] }[];
  vulnerable_version_range?: string;
  first_patched_version?: string;
}
export interface Detail {
  id?: string;
  ghsa_id?: string;
  summary?: string;
  details?: string;
  description?: string;
  aliases?: string[];
  identifiers?: { value: string }[];
  affected?: Affected[];
  vulnerabilities?: Affected[];
  references?: (string | { url: string })[];
}
export interface Reply {
  answer: string;
  mode: string;
  evidence: {
    citation: { id: string; url: string };
    summary: string;
    excerpt: string;
    affected: Affected[];
  }[];
}
export interface Snapshot {
  projects: Project[];
  health: Record<string, Health>;
  reports: Record<string, Report>;
  feed: Entry[];
}
export const date = (v?: string | null) =>
  v
    ? new Date(v).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "Never";
export async function api<T>(path: string, body?: object): Promise<T> {
  const form = body instanceof FormData;
  const res = await fetch(
    "/api" + path,
    body
      ? {
          method: "POST",
          headers: form ? {} : { "Content-Type": "application/json" },
          body: form ? body : JSON.stringify(body),
        }
      : {},
  );
  const value = await res.json().catch(() => null);
  if (!res.ok || value === null)
    throw new Error(
      value?.error?.message ||
        "Local API unavailable. Check FastAPI and retry.",
    );
  return value;
}
export const message = (e: unknown) =>
  e instanceof TypeError
    ? "Connection lost. Check your local server."
    : e instanceof Error
      ? e.message
      : "Request failed";
export async function snapshot(): Promise<Snapshot> {
  const projects: Project[] = [];
  for (;;) {
    const batch = await api<Project[]>(
      "/projects?limit=100&offset=" + projects.length,
    );
    projects.push(...batch);
    if (batch.length < 100) break;
  }
  const reports: Snapshot["reports"] = {};
  for (let n = 0; n < projects.length; n += 5)
    await Promise.all(
      projects.slice(n, n + 5).map(async (p) => {
        const path = "/projects/" + p.id + "/scans";
        const [latest] = await api<Scan[]>(path + "?limit=1");
        if (latest) reports[p.id] = await api<Report>(path + "/" + latest.id);
      }),
    );
  const [health, feed] = await Promise.all([
    api<Snapshot["health"]>("/sync/health"),
    api<Entry[]>("/advisories?limit=6"),
  ]);
  return { projects, reports, health, feed };
}
