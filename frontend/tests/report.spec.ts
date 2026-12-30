import { test, expect } from "@playwright/test";
import { facts, type Evidence } from "../src/report";
import type { Report } from "../src/api";

const hit: Evidence = {
  citation: { id: "TEST", url: "https://example.org" },
  summary: "",
  excerpt: "",
  affected: [
    {
      package: { ecosystem: "PyPI", name: "example_pkg" },
      ranges: [
        {
          type: "ECOSYSTEM",
          events: [
            { introduced: "0" },
            { fixed: "1.1" },
            { introduced: "2" },
            { fixed: "2.4" },
          ],
        },
      ],
    },
  ],
};
const scan: Report = {
  id: "scan",
  revision: 1,
  created: "",
  index_ready: true,
  findings: [
    {
      package: "example-pkg",
      installed_version: "2.3",
      ecosystem: "PyPI",
      status: "affected",
      advisories: [
        {
          advisory_id: "TEST",
          fixed_versions: ["2.4"],
          severity: "unknown",
          references: [],
        },
      ],
    },
  ],
};
test("only the scanner-confirmed release line yields a recommendation", () => {
  const [row] = facts(hit, scan);
  expect(row.bounds).toEqual([
    { range: "< 1.1", fix: "1.1" },
    { range: "≥ 2 and < 2.4", fix: "2.4" },
  ]);
  expect(row.scanned).toEqual([{ version: "2.3", fixes: ["2.4"] }]);
  expect(facts(hit)[0].scanned).toEqual([]);
  for (const change of [
    { package: "other" },
    { installed_version: null },
    { status: "unknown" },
    { ecosystem: "npm" },
  ]) {
    expect(
      facts(hit, { ...scan, findings: [{ ...scan.findings[0], ...change }] })[0]
        .scanned,
    ).toEqual([]);
  }
  expect(
    facts({ ...hit, citation: { ...hit.citation, id: "OTHER" } }, scan)[0]
      .scanned,
  ).toEqual([]);
});
test("missing, mismatched, last affected and commit versions never imply fixes", () => {
  const inputs: Evidence["affected"] = [
    {},
    { first_patched_version: "9" },
    {
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "1" }, { last_affected: "2.4" }],
        },
      ],
    },
    {
      ranges: [
        { type: "GIT", events: [{ introduced: "0" }, { fixed: "2.4" }] },
      ],
    },
  ];
  for (const entry of inputs) {
    const [row] = facts(
      { ...hit, affected: [{ package: hit.affected[0].package, ...entry }] },
      scan,
    );
    expect(row.scanned[0].fixes).toEqual([]);
  }
});
