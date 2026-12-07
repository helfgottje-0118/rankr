// Duplicate detection.
//  1. Exact: identical fingerprint (same file, class and normalised code) already stored.
//  2. Near: same class + same file/component + CWE, with code-token similarity >= 0.75.
//  3. Known: finding matches a published CVE for the same component/class (set by the
//     WordPress correlation step) — reported as "previously documented", not new.
// A finding is only marked duplicateOf when the earlier one was already submitted or
// otherwise triaged; otherwise it's a re-detection of the same open finding.
import { listFindings } from "../store.js";

function tokens(s) {
  return new Set(String(s || "").toLowerCase().replace(/\$/g, " ").split(/[^a-z0-9_]+/).filter((t) => t.length > 1));
}

export function similarity(a, b) {
  const A = tokens(a), B = tokens(b);
  if (!A.size || !B.size) return 0;
  let inter = 0;
  for (const t of A) if (B.has(t)) inter++;
  return inter / (A.size + B.size - inter);
}

const SUBMITTED = new Set(["submitted", "triaged", "needs-more-info", "accepted", "resolved", "rewarded", "duplicate", "informative"]);

export function findSimilar(f, pool, threshold = 0.75) {
  const out = [];
  for (const g of pool) {
    if (g === f || g.id === f.id) continue;
    if (f.fingerprint && g.fingerprint === f.fingerprint) { out.push({ id: g.id, match: "exact", similarity: 1 }); continue; }
    if (g.category !== f.category) continue;
    const sameComponent = g.file === f.file || (g.target?.name && g.target?.name === f.target?.name && g.file?.split("/").pop() === f.file?.split("/").pop());
    if (!sameComponent) continue;
    if (f.cwe && g.cwe && f.cwe !== g.cwe) continue;
    const sim = similarity(f.snippet, g.snippet);
    if (sim >= threshold) out.push({ id: g.id, match: "near", similarity: Math.round(sim * 100) / 100 });
  }
  return out.sort((a, b) => b.similarity - a.similarity);
}

export function markDuplicates(findings, pool = listFindings()) {
  for (const f of findings) {
    // An exact fingerprint match is the same finding re-detected (merged on save), not a duplicate.
    const matches = findSimilar(f, pool).filter((m) => m.match !== "exact");
    const sub = matches.find((m) => SUBMITTED.has(pool.find((g) => g.id === m.id)?.submission?.status));
    if (sub) {
      f.duplicateOf = sub.id;
      f.duplicateMatch = sub;
    } else if (matches.length) {
      f.relatedFindings = matches.slice(0, 5);
    }
  }
  return findings;
}
