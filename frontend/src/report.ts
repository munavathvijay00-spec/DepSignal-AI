import type { Affected, Reply, Report } from "./api";

export type Evidence = Reply["evidence"][number];

function normalize(name: string, ecosystem: string) {
  return ecosystem === "PyPI"
    ? name.toLowerCase().replace(/[-_.]+/g, "-")
    : name;
}

function intervals(entry: Affected) {
  const result: { range: string; fix?: string }[] = [];
  if (entry.vulnerable_version_range || entry.first_patched_version)
    result.push({
      range: entry.vulnerable_version_range || "Unknown",
      fix: entry.first_patched_version,
    });
  for (const { type, events } of entry.ranges ?? []) {
    if (!["SEMVER", "ECOSYSTEM"].includes(type)) continue;
    let start: string | undefined;
    for (const event of events) {
      if (event.introduced) {
        start = event.introduced;
        continue;
      }
      if (start === undefined) continue;
      const end = event.fixed || event.last_affected || event.limit;
      if (end) {
        const lower = start === "0" ? "" : "≥ " + start + " and ";
        result.push({
          range: lower + (event.last_affected ? "≤ " : "< ") + end,
          fix: event.fixed,
        });
      }
      start = undefined;
    }
    if (start)
      result.push({
        range: start === "0" ? "No upper bound reported" : "≥ " + start,
      });
  }
  return result;
}

// The scanner chooses the applicable release line. Never infer one from a
// nearby version, another package, a Git commit or a last_affected event.
export function facts(hit: Evidence, report?: Report) {
  return hit.affected.map((entry) => {
    const pkg = entry.package;
    const ecosystem = pkg?.ecosystem === "pip" ? "PyPI" : pkg?.ecosystem;
    const bounds = intervals(entry);
    const scanned =
      report?.findings.flatMap((f) => {
        if (
          !pkg?.name ||
          f.status !== "affected" ||
          !f.package ||
          !f.installed_version ||
          f.ecosystem !== ecosystem ||
          normalize(f.package, ecosystem) !== normalize(pkg.name, ecosystem)
        )
          return [];
        const match = f.advisories.find(
          (m) => m.advisory_id === hit.citation.id,
        );
        if (!match) return [];
        const verified = bounds.filter(
          (b) => b.fix && match.fixed_versions.includes(b.fix),
        );
        return [
          {
            version: f.installed_version,
            fixes: [
              ...new Set(verified.flatMap((b) => (b.fix ? [b.fix] : []))),
            ],
          },
        ];
      }) ?? [];
    return { entry, name: pkg?.name || "Unknown", ecosystem, bounds, scanned };
  });
}
