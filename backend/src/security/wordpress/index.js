// WordPress research engine: fetch public plugin/theme sources, analyze them,
// correlate with published CVEs, and compare vulnerable vs patched releases.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { analyzeWordPress, contextualize } from "./analyzer.js";
import { scanProject, fingerprint, summarise } from "../sast/engine.js";
import { computeScore } from "../scoring.js";
import { wporg, wpscan, wordfence } from "../intel/wordpress.js";
import { nvd } from "../intel/nvd.js";
import { kev, epss } from "../intel/sources.js";
import { safeSource } from "../intel/http.js";
import { matchStatus, canonicalId } from "../intel/index.js";
import { compareVersions } from "../version.js";
import { rankrHome, upsertFindings, recordScan, audit, newId } from "../store.js";
import { markDuplicates } from "../bounty/duplicates.js";
import { bountyEligibility } from "../bounty/programs.js";

// ---------------- source import ----------------
export async function fetchComponent(type, slug, version) {
  if (!/^[a-z0-9][a-z0-9-]{0,100}$/.test(slug)) throw new Error("invalid slug");
  if (version && !/^[\w.\-]{1,40}$/.test(version)) throw new Error("invalid version");
  let v = version;
  if (!v) {
    const info = type === "theme" ? await wporg.themeInfo(slug) : await wporg.pluginInfo(slug);
    if (info.error) throw new Error(`WordPress.org: ${info.error}`);
    v = info.version;
  }
  const dest = path.join(rankrHome(), "wp-sources", type, slug, v);
  const marker = path.join(dest, ".rankr-complete");
  if (fs.existsSync(marker)) return { dir: componentDir(dest, slug), version: v, cached: true };
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  const url = wporg.downloadUrl(type, slug, v);
  const res = await fetch(url, { headers: { "user-agent": "rankr-security-research/1.0" } });
  if (!res.ok) throw new Error(`download failed (${res.status}) for ${url}`);
  const zip = path.join(dest, "source.zip");
  fs.writeFileSync(zip, Buffer.from(await res.arrayBuffer()));
  // -n: never overwrite; extraction confined to dest. Reject archives with absolute/.. paths.
  const list = spawnSync("unzip", ["-Z1", zip], { encoding: "utf8" });
  if (list.status !== 0) throw new Error("not a valid zip archive");
  if (list.stdout.split("\n").some((n) => n.startsWith("/") || n.split("/").includes(".."))) throw new Error("archive contains unsafe paths");
  const r = spawnSync("unzip", ["-q", "-n", zip, "-d", dest], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`unzip failed: ${r.stderr}`);
  fs.unlinkSync(zip);
  fs.writeFileSync(marker, new Date().toISOString());
  audit("wp.fetch", { type, slug, version: v, url });
  return { dir: componentDir(dest, slug), version: v, cached: false };
}

function componentDir(dest, slug) {
  const inner = path.join(dest, slug);
  if (fs.existsSync(inner)) return inner;
  const dirs = fs.readdirSync(dest, { withFileTypes: true }).filter((d) => d.isDirectory());
  return dirs.length === 1 ? path.join(dest, dirs[0].name) : dest;
}

// ---------------- CVE correlation ----------------
export async function correlate(component) {
  const { type, slug, version } = component;
  if (type === "unknown") return { records: [], sources: [], note: "not a WordPress component" };
  const wpType = type === "core" ? "core" : type;
  const jobs = [
    safeSource("wpscan", () => wpscan.component(wpType, type === "core" ? version : slug)),
    safeSource("wordfence", () => wordfence.component(wpType, slug)),
    safeSource("nvd", () => nvd.search({ keyword: type === "core" ? "wordpress" : slug.replace(/-/g, " "), limit: 200 })),
  ];
  if (type === "plugin") jobs.push(safeSource("wordpress.org", async () => [{ __meta: "plugin", ...(await wporg.pluginInfo(slug)) }]));
  if (type === "theme") jobs.push(safeSource("wordpress.org", async () => [{ __meta: "theme", ...(await wporg.themeInfo(slug)) }]));
  if (type === "core") jobs.push(safeSource("wordpress.org", async () => [{ __meta: "core", ...(await wporg.coreStatus(version)) }]));
  const sources = await Promise.all(jobs);
  const meta = sources.flatMap((s) => s.results.filter((r) => r.__meta))[0] || null;
  const raw = sources.flatMap((s) => s.results.filter((r) => !r.__meta));
  // Keep NVD records only if their CPE/affected data names this component (keyword hits are noisy).
  const relevant = raw.filter((r) => r.source !== "nvd" || (r.affected || []).some((a) => [a.product, a.package].filter(Boolean).some((p) => normalize(p) === normalize(slug) || (type === "core" && p === "wordpress"))));
  const byId = new Map();
  for (const r of relevant) {
    const id = canonicalId(r);
    const prev = byId.get(id);
    if (!prev) byId.set(id, { ...r, id, sources: [r.source] });
    else { prev.sources = [...new Set([...prev.sources, r.source])]; prev.affected.push(...r.affected); prev.cvss = prev.cvss || r.cvss; prev.cwes = [...new Set([...prev.cwes, ...r.cwes])]; }
  }
  const records = [...byId.values()];
  for (const r of records) r.match = matchStatus(r, { product: slug === "wordpress" ? "wordpress" : slug, pkg: slug, version });
  const ids = records.map((r) => r.id).filter((x) => /^CVE-/.test(x));
  const [k, e] = await Promise.all([safeSource("cisa-kev", () => kev.lookup(ids)), safeSource("epss", () => epss.lookup(ids))]);
  for (const r of records) { r.kev = k.results?.[r.id] || null; r.epss = e.results?.[r.id] || null; }
  const latest = meta?.version;
  return {
    records: records.sort((a, b) => (b.match.status === "confirmed") - (a.match.status === "confirmed") || (b.cvss?.score || 0) - (a.cvss?.score || 0)),
    meta,
    latestVersion: latest,
    isLatest: latest && version ? compareVersions(version, latest) >= 0 : null,
    sources: [...sources, k, e].map((s) => ({ source: s.source, ok: s.ok, error: s.error, count: s.results?.length ?? (s.results ? Object.keys(s.results).length : 0) })),
  };
}

function normalize(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]/g, "");
}

const CWE_CLASS = { "CWE-89": "sqli", "CWE-79": "xss", "CWE-78": "cmdi", "CWE-22": "path-traversal", "CWE-23": "path-traversal", "CWE-98": "path-traversal", "CWE-918": "ssrf", "CWE-502": "deserialization", "CWE-862": "access-control", "CWE-863": "access-control", "CWE-285": "access-control", "CWE-284": "access-control", "CWE-352": "csrf", "CWE-434": "file-upload", "CWE-94": "code-injection", "CWE-601": "open-redirect", "CWE-200": "access-control" };

function classOf(rec) {
  for (const c of rec.cwes || []) if (CWE_CLASS[c]) return CWE_CLASS[c];
  const t = `${rec.title} ${rec.description}`.toLowerCase();
  if (/sql injection/.test(t)) return "sqli";
  if (/cross[- ]site scripting|xss/.test(t)) return "xss";
  if (/request forgery|csrf/.test(t) && !/server[- ]side/.test(t)) return "csrf";
  if (/missing authori[sz]ation|authorization bypass|capability check|privilege escalation|access control/.test(t)) return "access-control";
  if (/file upload/.test(t)) return "file-upload";
  if (/path traversal|directory traversal|file inclusion|arbitrary file (read|download|deletion)/.test(t)) return "path-traversal";
  if (/object injection|deserialization/.test(t)) return "deserialization";
  if (/server[- ]side request forgery|ssrf/.test(t)) return "ssrf";
  if (/remote code execution|code injection/.test(t)) return "code-injection";
  return "other";
}

// ---------------- full analysis ----------------
export async function analyzeComponent(target, opts = {}) {
  const root = path.resolve(target);
  const started = Date.now();
  const wp = analyzeWordPress(root);
  const comp = wp.component;
  if (opts.version) comp.version = opts.version;
  const { scan, findings: sast } = await scanProject(root, { persist: false, targetType: `wordpress-${comp.type}`, targetName: comp.slug, targetVersion: comp.version, tools: opts.tools });
  const intel = opts.offline ? { records: [], sources: [], note: "offline" } : await correlate(comp).catch((e) => ({ records: [], sources: [{ source: "correlation", ok: false, error: e.message }] }));

  // Merge WordPress-structural findings with SAST findings.
  const target_ = { type: `wordpress-${comp.type}`, wpType: comp.type, root, name: comp.slug, slug: comp.slug, version: comp.version, activeInstalls: intel.meta?.activeInstalls };
  const wpFindings = wp.findings.map((f) => ({ ...f, detectedBy: [f.tool], relatedRules: [f.ruleId], kind: "potential-new", evidenceType: "static-analysis", status: "new", target: target_ }));
  // Drop structural duplicates (same rule + same handler).
  const seen = new Set();
  const dedupWp = wpFindings.filter((f) => { const k = `${f.ruleId}|${f.file}|${f.line}`; if (seen.has(k)) return false; seen.add(k); return true; });
  let findings = [...dedupWp, ...contextualize(sast, wp).map((f) => ({ ...f, target: target_ }))];

  // Known published vulnerabilities affecting this exact version.
  const affecting = intel.records.filter((r) => r.match.status === "confirmed");
  for (const r of affecting) {
    findings.push({
      ruleId: `wp.known-vulnerability.${r.id}`, tool: "rankr-intel", title: `${comp.name || comp.slug} ${comp.version}: ${r.title}`.slice(0, 200), category: classOf(r) === "other" ? "vulnerable-dependency" : classOf(r),
      cwe: r.cwes[0], severity: r.severity && r.severity !== "unknown" ? r.severity : "medium", confidence: "high", file: comp.mainFile || "(component)", line: 1,
      snippet: `${comp.slug} ${comp.version}`, message: r.description?.slice(0, 600), remediation: fixedText(r, comp),
      cves: [r.id, ...(r.aliases || [])].filter((x) => /^CVE-/.test(x)), knownIds: [r.id, ...(r.aliases || [])], cvss: r.cvss?.score ?? null, kev: r.kev, epss: r.epss,
      kind: "known-cve", versionStatus: "confirmed", detectedBy: ["rankr-intel"], reachability: "reachable", authRequired: authFromText(r), evidenceType: "intelligence", status: "new", target: target_,
      evidence: { match: r.match, sources: r.sources, references: r.references?.slice(0, 8) },
    });
  }
  // Separate new potential vulnerabilities from previously documented ones.
  for (const f of findings) {
    if (f.kind === "known-cve") continue;
    const same = affecting.filter((r) => classOf(r) === f.category);
    if (same.length) {
      f.possiblyKnown = same.map((r) => r.id);
      f.knownNote = `This version is affected by published ${f.category} issue(s) ${same.map((r) => r.id).join(", ")}; confirm whether this finding is the documented root cause before treating it as new.`;
    }
    if (intel.isLatest) f.versionStatus = "latest-release";
  }
  for (const f of findings) {
    f.fingerprint = fingerprint(f);
    f.bounty = bountyEligibility(f);
  }
  findings = markDuplicates(findings);
  for (const f of findings) f.score = computeScore(f);
  findings.sort((a, b) => b.score.score - a.score.score);

  const result = {
    scan: { ...scan, id: newId("SCAN"), type: `wordpress-${comp.type}`, durationMs: Date.now() - started, summary: summarise(findings) },
    component: { ...comp, latestVersion: intel.latestVersion, isLatest: intel.isLatest, closed: intel.meta?.closed || false, activeInstalls: intel.meta?.activeInstalls },
    surface: wp.surface,
    index: wp.index,
    intel: { sources: intel.sources, records: intel.records.map((r) => ({ id: r.id, title: r.title, severity: r.severity, cvss: r.cvss?.score, cwes: r.cwes, match: r.match, kev: !!r.kev, epss: r.epss?.epss, sources: r.sources })) },
    findings,
  };
  if (opts.persist !== false) {
    const { added, updated } = upsertFindings(findings.map((f) => ({ ...f, scanId: result.scan.id })));
    const idByFp = new Map([...added, ...updated].map((f) => [f.fingerprint, f.id]));
    for (const f of findings) f.id = idByFp.get(f.fingerprint);
    result.scan.newFindings = added.length;
    recordScan({ ...result.scan, root, component: result.component });
    audit("wp.analyze", { root, slug: comp.slug, version: comp.version, findings: findings.length });
  }
  return result;
}

function fixedText(r, comp) {
  const fixed = [...new Set((r.affected || []).flatMap((a) => (a.ranges || []).map((x) => x.fixed)).filter(Boolean))];
  return fixed.length ? `Update ${comp.slug} to ${fixed.sort(compareVersions).pop()} or later.` : `No fixed version recorded; check the vendor advisory${comp.type === "plugin" ? " or remove the plugin" : ""}.`;
}

function authFromText(r) {
  const t = `${r.title} ${r.description}`.toLowerCase();
  if (/unauthenticated/.test(t)) return "none";
  if (/subscriber/.test(t)) return "subscriber";
  if (/contributor/.test(t)) return "contributor";
  if (/author\+|author-level|author level/.test(t)) return "contributor";
  if (/editor/.test(t)) return "editor";
  if (/admin(istrator)?(\+|-level| level| privileges)/.test(t)) return "administrator";
  if (/authenticated/.test(t)) return "subscriber";
  return "unknown";
}

export { analyzeWordPress };
