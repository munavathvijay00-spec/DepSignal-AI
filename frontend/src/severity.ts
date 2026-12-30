import { CVSS31, CVSS30, CVSS40 } from "@pandatix/js-cvss";
import type { Match } from "./api";
export const bands = ["Critical", "High", "Medium", "Low", "None", "Unknown"];
export const colors = [
  "#da334c",
  "#ed762a",
  "#deb047",
  "#30957f",
  "#9581bc",
  "#8f9895",
];
export function severity(m: Match) {
  if (typeof m.severity === "string") {
    const i = bands.findIndex(
      (b) => b.toLowerCase() === String(m.severity).toLowerCase(),
    );
    return i < 0 ? 5 : i;
  }
  const scores = m.severity.map(({ score }) => {
    try {
      return score.startsWith("CVSS:4")
        ? new CVSS40(score).Score()
        : score.startsWith("CVSS:3.1")
          ? new CVSS31(score).BaseScore()
          : new CVSS30(score).BaseScore();
    } catch {
      return -1;
    }
  });
  const v = Math.max(...scores);
  return v >= 9 ? 0 : v >= 7 ? 1 : v >= 4 ? 2 : v > 0 ? 3 : v === 0 ? 4 : 5;
}
