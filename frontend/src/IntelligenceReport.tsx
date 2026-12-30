import { useEffect, useRef } from "react";
import {
  BookOpen,
  CheckCircle2,
  FileSearch,
  GitBranch,
  Package,
  ShieldCheck,
  Tag,
  Wrench,
} from "lucide-react";
import type { Reply, Report } from "./api";
import { Source, Ranges } from "./intel";
import { facts, type Evidence } from "./report";

function Advisory({
  hit,
  scan,
  answer,
}: {
  hit: Evidence;
  scan?: Report;
  answer: string;
}) {
  const { id, url } = hit.citation;
  const quote = answer
    .split("\n")
    .find((line) => line.startsWith("[" + id + "] "))
    ?.slice(id.length + 3);
  const summary = quote || hit.summary || hit.excerpt || "Summary unavailable";
  const packages = facts(hit, scan);
  return (
    <div className="advisory-report">
      <h3>{summary}</h3>
      {packages.length === 0 && (
        <p>
          Dependency, version range and fix unavailable for {id}. Review the
          source before making changes.
        </p>
      )}
      {packages.map(({ entry, name, ecosystem, bounds, scanned }, i) => {
        const releases = [
          ...new Set(bounds.flatMap((b) => (b.fix ? [b.fix] : []))),
        ];
        const actionable = scanned.filter((s) => s.fixes.length);
        return (
          <div className="report-package" key={i}>
            <dl className="report-grid">
              <div>
                <dt>
                  <Tag />
                  Advisory ID
                </dt>
                <dd>
                  <code>{id}</code>
                </dd>
              </div>
              <div>
                <dt>
                  <Package />
                  Affected dependency
                </dt>
                <dd>{name}</dd>
                <small>
                  {ecosystem} ·{" "}
                  {scanned.length
                    ? "Scanned " + scanned.map((s) => s.version).join(", ")
                    : "Scan match unavailable"}
                </small>
              </div>
              <div>
                <dt>
                  <GitBranch />
                  Affected range
                </dt>
                <dd>
                  {bounds.length
                    ? bounds.map((b, j) => <div key={j}>{b.range}</div>)
                    : "Unknown"}
                </dd>
                {!!entry.versions?.length && (
                  <small>
                    {entry.versions.length} versions listed in evidence
                  </small>
                )}
              </div>
              <div>
                <dt>
                  <ShieldCheck />
                  Fixed version
                </dt>
                <dd>{releases.join(", ") || "Unknown"}</dd>
                <small>
                  {releases.length
                    ? "Reported by the advisory"
                    : "No release confirmed"}
                </small>
              </div>
            </dl>
            <div
              className={"remediation" + (actionable.length ? "" : " pending")}
            >
              <b>
                <Wrench />
                Recommended remediation
              </b>
              {scanned.map((s) => (
                <p key={s.version}>
                  {s.fixes.length
                    ? "For " +
                      name +
                      " " +
                      s.version +
                      ", review " +
                      s.fixes.join(" or ") +
                      " as a fix for this advisory. Test compatibility and rescan after upgrading."
                    : "No matching fix confirmed for " +
                      name +
                      " " +
                      s.version +
                      ". Review the upstream guidance before changing versions."}
                </p>
              ))}
              {!scanned.length && (
                <p>
                  Scan confirmation unavailable. Check the exact package and
                  version against the source and run a fresh scan before
                  choosing a fix.
                </p>
              )}
            </div>
          </div>
        );
      })}
      <div className="source-row">
        <BookOpen />
        <span>Source</span>
        <Source url={url} label={id} />
      </div>
      <details>
        <summary>Supporting evidence</summary>
        {hit.excerpt && <p>{hit.excerpt}</p>}
        <Ranges items={hit.affected} />
      </details>
    </div>
  );
}

export function IntelligenceReport({
  reply,
  scan,
  groq,
}: {
  reply: Reply;
  scan?: Report;
  groq: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (
      document.activeElement !== document.body &&
      !document.activeElement?.closest(".studio")
    )
      return;
    ref.current?.focus({ preventScroll: true });
    if (window.matchMedia("(max-width: 920px)").matches)
      ref.current?.scrollIntoView({ block: "start" });
  }, []);
  const empty = reply.mode === "abstain" || !reply.evidence.length;
  return (
    <div
      className="report-result"
      ref={ref}
      tabIndex={-1}
      role="region"
      aria-label="Analyst report"
    >
      {empty ? (
        <div className="empty">
          <FileSearch />
          <h3>Insufficient evidence.</h3>
          <p>
            Check the selected project and its latest scan. Try an advisory ID
            from the findings.
          </p>
        </div>
      ) : (
        <>
          <div className="report-top">
            <span>
              <CheckCircle2 />
              Evidence found
            </span>
            <span className="badge">
              {reply.mode === "groq"
                ? "Groq · verified excerpts"
                : groq
                  ? "Evidence only · fallback"
                  : "Evidence only"}
            </span>
          </div>
          {reply.evidence.map((hit) => (
            <Advisory
              key={hit.citation.id}
              hit={hit}
              scan={scan}
              answer={reply.mode === "groq" ? reply.answer : ""}
            />
          ))}
        </>
      )}
    </div>
  );
}
