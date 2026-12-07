// SAST orchestrator: runs the native analyzer and every available external tool,
// merges overlapping results, assigns reachability/auth context, fingerprints,
// scores and (optionally) persists findings.
import fs from "node:fs";
import path from "node:path";
import { runNative, walkFiles } from "./native.js";
import { runSemgrep, runGitleaks, runOsvScanner, runBandit, runGosec, runBrakeman, runCodeQL } from "./tools.js";
import { scanDependencies } from "./deps.js";
import { computeScore } from "../scoring.js";
import { sha1, newId, upsertFindings, recordScan, audit } from "../store.js";
import { markDuplicates } from "../bounty/duplicates.js";

const CONF_ORDER = ["low", "medium", "high"];
const SEV_ORDER = ["info", "low", "medium", "high", "critical"];

// Categories considered equivalent when merging results from different tools.
const CAT_ALIAS = { "file-inclusion": "path-traversal", "object-injection": "deserialization" };

function normSnippet(s) {
  return String(s || "").replace(/\s+/g, " ").replace(/["'`]/g, "").trim().slice(0, 160);
}

export function fingerprint(f) {
  if (f.category === "vulnerable-dependency") return sha1(`dep|${f.package?.ecosystem}|${f.package?.name}|${f.package?.version}|${[...(f.cves || []), ...(f.knownIds || [])].sort()[0]}`);
  // Line-number independent: survives unrelated edits above the finding.
  return sha1(`code|${f.file}|${CAT_ALIAS[f.category] || f.category}|${normSnippet(f.snippet)}`);
}

function mergeFindings(list) {
  const out = [];
  const depIndex = new Map();
  const codeIndex = new Map();
  for (const f of list) {
    f.category = CAT_ALIAS[f.category] || f.category;
    if (f.category === "vulnerable-dependency") {
      const ids = [...new Set([...(f.cves || []), ...(f.knownIds || [])])];
      const key = `${f.package?.ecosystem}|${f.package?.name}|${f.package?.version}`;
      const existing = (depIndex.get(key) || []).find((e) => e.knownIds.some((x) => ids.includes(x)));
      if (existing) {
        existing.detectedBy = [...new Set([...existing.detectedBy, f.tool])];
        existing.knownIds = [...new Set([...existing.knownIds, ...ids])];
        existing.cves = [...new Set([...(existing.cves || []), ...(f.cves || [])])];
        if (existing.file === "(manifest)" || (existing.line === 1 && f.line > 1)) { existing.file = f.file; existing.line = f.line; }
        continue;
      }
      const rec = { ...f, knownIds: ids, detectedBy: [f.tool] };
      depIndex.set(key, [...(depIndex.get(key) || []), rec]);
      out.push(rec);
      continue;
    }
    // Code findings: same file, same class, lines within 2 => same issue.
    const bucket = `${f.file}|${f.category}`;
    const near = (codeIndex.get(bucket) || []).find((e) => Math.abs((e.line || 0) - (f.line || 0)) <= 2);
    if (near) {
      near.detectedBy = [...new Set([...near.detectedBy, f.tool])];
      near.relatedRules = [...new Set([...(near.relatedRules || [near.ruleId]), f.ruleId])];
      if (SEV_ORDER.indexOf(f.severity) > SEV_ORDER.indexOf(near.severity)) near.severity = f.severity;
      if (CONF_ORDER.indexOf(f.confidence) > CONF_ORDER.indexOf(near.confidence)) near.confidence = f.confidence;
      if (!near.cwe && f.cwe) near.cwe = f.cwe;
      if (!near.evidence?.flow && f.evidence?.flow) near.evidence = { ...near.evidence, ...f.evidence };
      continue;
    }
    const rec = { ...f, detectedBy: [f.tool], relatedRules: [f.ruleId] };
    codeIndex.set(bucket, [...(codeIndex.get(bucket) || []), rec]);
    out.push(rec);
  }
  // Independent agreement between tools raises confidence one step.
  for (const f of out) {
    if (f.detectedBy.length > 1 && f.category !== "vulnerable-dependency") {
      const i = CONF_ORDER.indexOf(f.confidence);
      if (i >= 0 && i < 2) f.confidence = CONF_ORDER[i + 1];
    }
  }
  return out;
}

// Is a dependency actually imported by first-party code?
function importIndex(root) {
  const idx = { npm: new Set(), PyPI: new Set(), Packagist: null, Go: new Set(), RubyGems: new Set() };
  let n = 0;
  for (const f of walkFiles(root)) {
    if (++n > 5000) break;
    const ext = path.extname(f);
    if (![".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go", ".rb"].includes(ext)) continue;
    let t;
    try { t = fs.readFileSync(f, "utf8"); } catch { continue; }
    for (const m of t.matchAll(/(?:require\(\s*|from\s+|import\s+)['"]((?:@[\w.-]+\/)?[\w.-]+)/g)) idx.npm.add(m[1]);
    for (const m of t.matchAll(/^\s*(?:from|import)\s+([\w]+)/gm)) idx.PyPI.add(m[1].toLowerCase());
    for (const m of t.matchAll(/"([\w.-]+\.[\w]+\/[\w./-]+)"/g)) idx.Go.add(m[1]);
    for (const m of t.matchAll(/^\s*require\s+['"]([\w-]+)/gm)) idx.RubyGems.add(m[1]);
  }
  return idx;
}

function reachabilityFor(f, imports) {
  if (f.category === "vulnerable-dependency") {
    const eco = f.package?.ecosystem;
    const name = f.package?.name || "";
    if (f.evidence?.devDependency) return "not-imported";
    if (eco === "npm") return imports.npm.has(name) ? "imported" : "unknown";
    if (eco === "PyPI") return imports.PyPI.has(name.toLowerCase().replace(/-/g, "_")) || imports.PyPI.has(name.toLowerCase()) ? "imported" : "unknown";
    if (eco === "Go") return [...imports.Go].some((p) => p.startsWith(name)) ? "imported" : "unknown";
    if (eco === "RubyGems") return imports.RubyGems.has(name) ? "imported" : "unknown";
    return "unknown";
  }
  if (f.evidence?.flow || f.evidence?.source || f.evidence?.dataflow?.source) return "source-to-sink";
  return "unknown";
}

function isTestPath(p) {
  return /(^|\/)(tests?|spec|__tests__|fixtures?|examples?|e2e)(\/|$)|[._-](test|spec)\.\w+$/i.test(p || "");
}

export async function scanProject(target, opts = {}) {
  const root = path.resolve(target);
  if (!fs.existsSync(root)) throw new Error(`Path not found: ${root}`);
  const started = new Date();
  const native = runNative(root, opts);
  const langs = native.languages;
  const jobs = [];
  const want = (t) => !opts.tools || opts.tools.includes(t);
  if (want("semgrep")) jobs.push(runSemgrep(root));
  if (want("gitleaks")) jobs.push(runGitleaks(root));
  if (want("deps")) jobs.push(scanDependencies(root));
  if (want("osv-scanner")) jobs.push(runOsvScanner(root));
  if (want("bandit") && langs.python) jobs.push(runBandit(root));
  if (want("gosec") && langs.go) jobs.push(runGosec(root));
  if (want("brakeman") && langs.ruby) jobs.push(runBrakeman(root));
  if (want("codeql") && opts.codeql !== false) jobs.push(runCodeQL(root, langs));
  const results = [native, ...(await Promise.all(jobs))];

  let findings = mergeFindings(results.flatMap((r) => r.findings));
  const imports = findings.some((f) => f.category === "vulnerable-dependency") ? importIndex(root) : null;
  for (const f of findings) {
    f.kind = f.kind || (f.category === "vulnerable-dependency" ? "known-cve" : "potential-new");
    f.reachability = reachabilityFor(f, imports);
    f.authRequired = f.authRequired || "unknown";
    f.evidenceType = "static-analysis";
    f.target = { type: opts.targetType || "source", root, name: opts.targetName || path.basename(root), version: opts.targetVersion };
    if (isTestPath(f.file)) {
      f.context = "test-code";
      if (f.confidence === "high") f.confidence = "medium";
      else f.confidence = "low";
    }
    f.status = f.status || "new";
    f.fingerprint = fingerprint(f);
  }
  if (opts.enrich) await opts.enrich(findings);
  findings = markDuplicates(findings);
  for (const f of findings) f.score = computeScore(f);
  findings.sort((a, b) => b.score.score - a.score.score);

  const scanId = newId("SCAN");
  const summary = summarise(findings);
  const scan = {
    id: scanId,
    root,
    type: opts.targetType || "source",
    startedAt: started.toISOString(),
    durationMs: Date.now() - started.getTime(),
    filesAnalyzed: native.filesAnalyzed,
    languages: langs,
    tools: results.map((r) => ({ tool: r.tool, status: r.status, reason: r.reason, findings: r.findings.length, ms: r.ms, note: r.note })),
    summary,
  };
  if (opts.persist !== false) {
    const { added, updated } = upsertFindings(findings.map((f) => ({ ...f, scanId })));
    const idByFp = new Map([...added, ...updated].map((f) => [f.fingerprint, f.id]));
    for (const f of findings) f.id = idByFp.get(f.fingerprint);
    scan.newFindings = added.length;
    scan.existingFindings = updated.length;
    recordScan(scan);
    audit("scan", { scanId, root, findings: findings.length, tools: scan.tools.map((t) => `${t.tool}:${t.status}`) });
  }
  return { scan, findings };
}

export function summarise(findings) {
  const by = (k) => findings.reduce((m, f) => ((m[f[k]] = (m[f[k]] || 0) + 1), m), {});
  return {
    total: findings.length,
    bySeverity: by("severity"),
    byCategory: by("category"),
    byConfidence: by("confidence"),
    byKind: by("kind"),
    duplicates: findings.filter((f) => f.duplicateOf).length,
  };
}
