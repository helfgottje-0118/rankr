// Version parsing and range evaluation used for "confirmed affected" decisions.
// A match is only "confirmed" when a concrete version falls inside a range published
// by the source (OSV ranges, NVD CPE ranges, WPScan fixed_in). Everything else is
// "speculative" (e.g. a keyword hit with no version data).

export function parseVersion(v) {
  if (v === undefined || v === null) return null;
  const s = String(v).trim().replace(/^v/i, "");
  const m = s.match(/^(\d+(?:\.\d+)*)(?:[-+~_.]?([0-9A-Za-z.-]+))?/);
  if (!m) return null;
  return { nums: m[1].split(".").map(Number), pre: m[2] && !/^\d+$/.test(m[2]) ? m[2] : null, raw: s };
}

export function compareVersions(a, b) {
  const A = typeof a === "object" && a ? a : parseVersion(a);
  const B = typeof b === "object" && b ? b : parseVersion(b);
  if (!A || !B) return NaN;
  const n = Math.max(A.nums.length, B.nums.length);
  for (let i = 0; i < n; i++) {
    const x = A.nums[i] || 0;
    const y = B.nums[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  // 1.0.0-beta < 1.0.0
  if (A.pre && !B.pre) return -1;
  if (!A.pre && B.pre) return 1;
  if (A.pre && B.pre) return A.pre < B.pre ? -1 : A.pre > B.pre ? 1 : 0;
  return 0;
}

export const lt = (a, b) => compareVersions(a, b) < 0;
export const lte = (a, b) => compareVersions(a, b) <= 0;
export const gte = (a, b) => compareVersions(a, b) >= 0;

// range: { introduced?, fixed?, lastAffected?, startIncluding?, startExcluding?, endIncluding?, endExcluding? }
export function inRange(version, range) {
  const v = parseVersion(version);
  if (!v) return null;
  const start = range.introduced ?? range.startIncluding;
  if (start && start !== "0" && compareVersions(v, start) < 0) return false;
  if (range.startExcluding && compareVersions(v, range.startExcluding) <= 0) return false;
  const endEx = range.fixed ?? range.endExcluding;
  if (endEx && compareVersions(v, endEx) >= 0) return false;
  const endIn = range.lastAffected ?? range.endIncluding;
  if (endIn && compareVersions(v, endIn) > 0) return false;
  if (!start && !range.startExcluding && !endEx && !endIn) return null; // no range info
  return true;
}
