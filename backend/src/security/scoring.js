// RANKR Vulnerability Priority Score (RVPS) — 0..100.
//
// Nine factors, each with a fixed maximum, summed into a 0-100 priority score:
//
//   factor               max  what earns points
//   -------------------  ---  ---------------------------------------------------------
//   severity              25  CVSS base score x 2.5 (known CVE score, else class estimate)
//   confidence            15  high 15 / medium 9 / low 4 (+tool agreement already folded in)
//   verification          15  lab-verified 15 / partially reproduced 8 / not attempted 0
//                             (lab attempt that could NOT reproduce: -10 penalty)
//   reachability          10  user input reaches sink 10 / reachable 7 / dependency
//                             imported 6 / unknown 3 / not reachable 0
//   authentication        10  unauthenticated 10 / low-privilege 7 / unknown 5 /
//                             authenticated 4 / administrator 1
//   impact                10  by vulnerability class (RCE-class 10 … open redirect 3)
//   affected versions      5  confirmed in a published range or current release 5 /
//                             speculative 2 / unknown 1
//   threat intelligence    5  CISA KEV 5 / EPSS >= 0.5 4 / EPSS >= 0.1 3 / has CVE 2
//   bug bounty             5  in scope of an imported program, class not excluded,
//                             not a duplicate 5; otherwise 0
//
// Caps and overrides: false positives score 0; findings backed only by AI suspicion
// (no tool or lab evidence) are capped at 40; duplicates are capped at 30.
// Bands: P1 >= 80, P2 60-79, P3 40-59, P4 20-39, P5 < 20.

const CLASS_CVSS = { critical: 9.5, high: 7.8, medium: 5.5, low: 3.1, info: 1.0 };
const IMPACT = {
  cmdi: 10, "code-injection": 10, deserialization: 10, "file-upload": 10,
  sqli: 9, "path-traversal": 8, "access-control": 8, auth: 8, secrets: 8, "wp-authorization": 8, "memory-safety": 8,
  ssrf: 7, xxe: 7, "vulnerable-dependency": 6, csrf: 5, "wp-nonce": 5,
  xss: 6, "business-logic": 6, "race-condition": 5, crypto: 4, "open-redirect": 3, "header-injection": 3, other: 2,
};
const AUTH = { none: 10, unauthenticated: 10, "low-privilege": 7, subscriber: 7, unknown: 5, authenticated: 4, contributor: 4, editor: 2, administrator: 1, admin: 1 };

export function computeScore(f, ctx = {}) {
  const breakdown = [];
  const add = (factor, points, max, reason) => breakdown.push({ factor, points: Math.round(points * 10) / 10, max, reason });

  // 1. severity
  const cvss = typeof f.cvss === "number" ? f.cvss : f.cvss?.score ?? CLASS_CVSS[f.severity] ?? 5;
  add("severity", Math.min(25, cvss * 2.5), 25, `${typeof f.cvss === "number" || f.cvss?.score ? "CVSS" : "estimated CVSS for " + f.severity + " class"} ${cvss}`);

  // 2. confidence
  const confPts = { high: 15, medium: 9, low: 4 }[f.confidence] ?? 4;
  add("confidence", confPts, 15, `${f.confidence || "low"} confidence${f.detectedBy?.length > 1 ? ` (agreed by ${f.detectedBy.join(", ")})` : ""}`);

  // 3. verification
  const v = f.verification?.status;
  if (v === "verified") add("verification", 15, 15, `reproduced in isolated lab (${f.verification.method || "controlled test"})`);
  else if (v === "partial") add("verification", 8, 15, "partially reproduced in lab");
  else if (v === "not-reproduced") add("verification", -10, 15, "lab attempt did not reproduce the issue");
  else add("verification", 0, 15, v === "blocked" ? "verification blocked (lab unavailable)" : "not yet verified");

  // 4. reachability
  const r = f.reachability || "unknown";
  const reachPts = { "source-to-sink": 10, reachable: 7, imported: 6, unknown: 3, "not-imported": 1, unreachable: 0 }[r] ?? 3;
  add("reachability", reachPts, 10, r);

  // 5. authentication
  const auth = f.authRequired || "unknown";
  add("authentication", AUTH[auth] ?? 5, 10, `required privilege: ${auth}`);

  // 6. impact
  add("impact", IMPACT[f.category] ?? 2, 10, `class: ${f.category}`);

  // 7. affected versions
  const vs = f.versionStatus || (f.kind === "known-cve" && f.package ? "confirmed" : f.kind === "potential-new" ? "current-code" : "unknown");
  const vsPts = { confirmed: 5, "current-code": 5, "latest-release": 5, speculative: 2, unknown: 1 }[vs] ?? 1;
  add("affected versions", vsPts, 5, vs === "current-code" ? "present in the analysed code" : vs);

  // 8. threat intel
  let ti = 0, tiReason = "no public CVE";
  if (f.kev) { ti = 5; tiReason = "listed in CISA KEV (exploited in the wild)"; }
  else if (f.epss?.epss >= 0.5) { ti = 4; tiReason = `EPSS ${f.epss.epss}`; }
  else if (f.epss?.epss >= 0.1) { ti = 3; tiReason = `EPSS ${f.epss.epss}`; }
  else if ((f.cves || []).length) { ti = 2; tiReason = `public CVE ${f.cves[0]}`; }
  add("threat intelligence", ti, 5, tiReason);

  // 9. bug bounty eligibility
  const b = ctx.bounty || f.bounty;
  if (b?.eligible) add("bug bounty", 5, 5, `in scope of ${b.program}`);
  else add("bug bounty", 0, 5, b?.reason || "no matching authorised program");

  let score = breakdown.reduce((s, x) => s + x.points, 0);
  const caps = [];
  if (f.status === "false-positive") { score = 0; caps.push("marked false positive"); }
  if (f.evidenceType === "ai-only") { score = Math.min(score, 40); caps.push("AI suspicion without tool/lab evidence (cap 40)"); }
  if (f.duplicateOf) { score = Math.min(score, 30); caps.push(`duplicate of ${f.duplicateOf} (cap 30)`); }
  score = Math.max(0, Math.min(100, Math.round(score)));
  const band = score >= 80 ? "P1" : score >= 60 ? "P2" : score >= 40 ? "P3" : score >= 20 ? "P4" : "P5";
  return { score, band, breakdown, caps, model: "RVPS-1" };
}

export function explainScore(s) {
  const lines = [`RANKR score ${s.score}/100 (${s.band})`];
  for (const b of s.breakdown) lines.push(`  ${b.factor.padEnd(20)} ${String(b.points).padStart(5)} / ${b.max}  ${b.reason}`);
  for (const c of s.caps || []) lines.push(`  cap: ${c}`);
  return lines.join("\n");
}
