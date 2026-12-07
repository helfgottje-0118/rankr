// Dashboard aggregation for the security research engine.
import { listFindings, listScans, readAudit } from "./store.js";
import { listPrograms } from "./bounty/programs.js";

export function dashboard() {
  const findings = listFindings().filter((f) => f.status !== "deleted");
  const scans = listScans();
  const active = findings.filter((f) => f.status !== "false-positive");
  const verified = active.filter((f) => f.verification?.status === "verified");
  const potentialNew = active.filter((f) => f.kind !== "known-cve" && !f.duplicateOf);
  const cve = active.filter((f) => (f.cves || []).length);
  const count = (arr, k) => arr.reduce((m, f) => ((m[f[k]] = (m[f[k]] || 0) + 1), m), {});

  const programs = listPrograms();
  const submissions = findings.filter((f) => f.submission);
  const subByState = count(submissions.map((f) => ({ s: f.submission.status })), "s");

  return {
    generatedAt: new Date().toISOString(),
    totals: {
      findings: active.length,
      critical: active.filter((f) => f.severity === "critical").length,
      high: active.filter((f) => f.severity === "high").length,
      verified: verified.length,
      potentialNew: potentialNew.length,
      knownCve: active.filter((f) => f.kind === "known-cve").length,
      wordpress: active.filter((f) => String(f.target?.type || "").startsWith("wordpress")).length,
      falsePositives: findings.filter((f) => f.status === "false-positive").length,
      duplicates: active.filter((f) => f.duplicateOf).length,
      aiFlaggedFalsePositive: active.filter((f) => f.aiFlag === "possible-false-positive").length,
    },
    bySeverity: count(active, "severity"),
    byCategory: count(active, "category"),
    byBand: count(active.map((f) => ({ b: f.score?.band })), "b"),
    byVerification: count(active.map((f) => ({ v: f.verification?.status || "not-attempted" })), "v"),
    cveIntelligence: {
      withCve: cve.length,
      inKev: active.filter((f) => f.kev).length,
      highEpss: active.filter((f) => f.epss?.epss >= 0.5).length,
      topCves: cve.flatMap((f) => f.cves).filter((v, i, a) => a.indexOf(v) === i).slice(0, 20),
    },
    bountyWorkspace: {
      programs: programs.length,
      authorized: programs.filter((p) => p.authorization.confirmed).length,
      eligibleFindings: active.filter((f) => f.bounty?.eligible).length,
      submissions: submissions.length,
      submissionStatus: subByState,
    },
    topFindings: active.sort((a, b) => (b.score?.score || 0) - (a.score?.score || 0)).slice(0, 15).map((f) => ({
      id: f.id, title: f.title, score: f.score?.score, band: f.score?.band, severity: f.severity, category: f.category,
      kind: f.kind, verification: f.verification?.status || "not-attempted", target: f.target?.name, file: f.file, line: f.line,
      cves: f.cves, kev: !!f.kev, eligible: f.bounty?.eligible || false,
    })),
    researchHistory: scans.slice(-20).reverse().map((s) => ({
      id: s.id, type: s.type, target: s.component?.slug || s.root?.split("/").pop(), at: s.startedAt, durationMs: s.durationMs,
      findings: s.summary?.total, newFindings: s.newFindings, tools: (s.tools || []).map((t) => `${t.tool}:${t.status}`),
    })),
    recentActivity: readAudit(25).reverse(),
  };
}
