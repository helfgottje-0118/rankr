// Adapters for external security tools. Each adapter returns
// { tool, status: "ran" | "skipped" | "failed", reason?, findings, ms, version? }
// and normalises results into the RANKR finding shape. Missing tools are reported
// as "skipped" with the install command — never silently treated as "no findings".
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const SEMGREP_RULES_DIR = fileURLToPath(new URL("./rules/semgrep", import.meta.url));

export function which(bin) {
  const r = spawnSync(process.platform === "win32" ? "where" : "which", [bin], { encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim().split("\n")[0] : null;
}

const PROXY_VARS = ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy", "NODE_USE_ENV_PROXY"];
export function run(cmd, args, { cwd, timeoutMs = 600000, env, offline = false } = {}) {
  return new Promise((resolve) => {
    // offline: hint only; we keep the HTTPS proxy in the env so any stray network call a
    // tool makes fails fast (proxy 403) instead of hanging on a direct connect timeout.
    const base = { ...process.env };
    // Run in its own process group so we can reap stray worker/telemetry children.
    const child = spawn(cmd, args, { cwd, env: { ...base, ...env }, stdio: ["ignore", "pipe", "pipe"], detached: true });
    let stdout = "", stderr = "", done = false;
    const finish = (code) => {
      if (done) return;
      done = true;
      clearTimeout(t);
      // Reap any lingering children (e.g. semgrep's background telemetry) that keep the
      // pipe open after the main process has exited; otherwise 'close' is delayed.
      try { process.kill(-child.pid, "SIGKILL"); } catch {}
      resolve({ code, stdout, stderr });
    };
    const t = setTimeout(() => { stderr += "\n[rankr] timed out"; try { process.kill(-child.pid, "SIGKILL"); } catch {} finish(-2); }, timeoutMs);
    child.stdout.on("data", (d) => { if (stdout.length < 200e6) stdout += d; });
    child.stderr.on("data", (d) => { if (stderr.length < 2e6) stderr += d; });
    child.on("error", (e) => { stderr += String(e); finish(-1); });
    // Resolve as soon as the main process exits; drain a tick of trailing output first.
    child.on("exit", (code) => setTimeout(() => finish(code), 50));
  });
}

const SEV = { ERROR: "high", WARNING: "medium", INFO: "low", HIGH: "high", MEDIUM: "medium", LOW: "low", CRITICAL: "critical", UNDEFINED: "low" };
const CONF = { HIGH: "high", MEDIUM: "medium", LOW: "low", High: "high", Medium: "medium", Weak: "low" };
const rel = (root, f) => (path.isAbsolute(f) ? path.relative(root, f) : f).replace(/^\.\//, "");

function categoryFromText(t) {
  const s = String(t).toLowerCase();
  if (/sql/.test(s)) return "sqli";
  if (/xss|cross.site.script|escap|html/.test(s)) return "xss";
  if (/command|shell|exec|subprocess|os\.system/.test(s)) return "cmdi";
  if (/path|traversal|directory|file.inclusion|lfi/.test(s)) return "path-traversal";
  if (/ssrf|request.forgery.*server|server.side.request/.test(s)) return "ssrf";
  if (/deserial|pickle|unserial|marshal|yaml\.load|object.injection/.test(s)) return "deserialization";
  if (/secret|password|credential|token|key/.test(s)) return "secrets";
  if (/crypt|hash|md5|sha1|cipher|random|tls|ssl|certificate/.test(s)) return "crypto";
  if (/csrf|nonce/.test(s)) return "csrf";
  if (/auth|capabilit|permission|access/.test(s)) return "access-control";
  if (/eval|code.inj/.test(s)) return "code-injection";
  if (/redirect/.test(s)) return "open-redirect";
  if (/race|toctou/.test(s)) return "race-condition";
  return "other";
}

// Semgrep's very first run initializes a settings file and will try to reach the registry,
// which hangs (~90s) behind a restrictive network. Pre-seed the settings file so every run
// is offline and fast. Honours SEMGREP_SETTINGS_FILE if the operator sets it.
let _sgVer;
function semgrepVersion() {
  if (_sgVer !== undefined) return _sgVer;
  // --version alone triggers an update check that can hang; disable it and the env probe.
  const r = spawnSync("semgrep", ["--version", "--disable-version-check"], { encoding: "utf8", timeout: 10000, env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0", SEMGREP_SEND_METRICS: "off" } });
  _sgVer = (r.stdout || "").trim().split("\n")[0] || "unknown";
  return _sgVer;
}

function ensureSemgrepSettings() {
  try {
    const file = process.env.SEMGREP_SETTINGS_FILE || path.join(os.homedir(), ".semgrep", "settings.yml");
    if (fs.existsSync(file) && fs.statSync(file).size > 0) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const uuid = (globalThis.crypto?.randomUUID?.() || Math.random().toString(36).slice(2));
    fs.writeFileSync(file, `has_shown_metrics_notification: true\nanonymous_user_id: ${uuid}\n`);
  } catch {}
}

// ------------------------------- Semgrep -------------------------------
export async function runSemgrep(root, { configs = [] } = {}) {
  const started = Date.now();
  if (!which("semgrep")) return { tool: "semgrep", status: "skipped", reason: "semgrep not installed (pip install semgrep)", findings: [], ms: 0 };
  ensureSemgrepSettings();
  const cfgs = [SEMGREP_RULES_DIR, ...configs, ...(process.env.RANKR_SEMGREP_CONFIG ? process.env.RANKR_SEMGREP_CONFIG.split(",") : [])];
  const args = ["scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--timeout", "30", "--max-target-bytes", "2000000", ...cfgs.flatMap((c) => ["--config", c]), root];
  const r = await run("semgrep", args, { timeoutMs: 900000, offline: true, env: { SEMGREP_SEND_METRICS: "off" } });
  let data;
  try { data = JSON.parse(r.stdout); } catch { return { tool: "semgrep", status: "failed", reason: (r.stderr || "no JSON output").slice(0, 400), findings: [], ms: Date.now() - started }; }
  const base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const findings = (data.results || []).map((x) => {
    const md = x.extra?.metadata || {};
    const cwe = [].concat(md.cwe || [])[0];
    return {
      ruleId: x.check_id.replace(/^.*?rules\.semgrep\./, "rankr-semgrep."),
      tool: "semgrep",
      title: md.title || x.check_id.split(".").pop().replace(/[-_]/g, " "),
      category: md.rankr_category || categoryFromText(`${x.check_id} ${x.extra?.message}`),
      cwe: cwe ? String(cwe).match(/CWE-\d+/)?.[0] : undefined,
      severity: md.rankr_severity || SEV[x.extra?.severity] || "medium",
      confidence: (md.confidence || "MEDIUM").toLowerCase(),
      language: (x.extra?.engine_kind, path.extname(x.path).slice(1)),
      file: rel(base, x.path),
      line: x.start?.line,
      endLine: x.end?.line,
      snippet: String(x.extra?.lines || "").trim().slice(0, 240),
      message: x.extra?.message,
      remediation: md.remediation,
      evidence: { dataflow: x.extra?.dataflow_trace ? summariseTrace(x.extra.dataflow_trace) : undefined },
    };
  });
  return { tool: "semgrep", status: "ran", findings, ms: Date.now() - started, errors: (data.errors || []).length, version: semgrepVersion() };
}

function summariseTrace(t) {
  const loc = (n) => (Array.isArray(n) && n[1] ? `${n[1][0]?.start?.line ?? "?"}:${String(n[1][1] || "").slice(0, 60)}` : "");
  try {
    return { source: loc(t.taint_source), sink: loc(t.taint_sink) };
  } catch { return undefined; }
}

// ------------------------------- Gitleaks -------------------------------
export async function runGitleaks(root) {
  const started = Date.now();
  if (!which("gitleaks")) return { tool: "gitleaks", status: "skipped", reason: "gitleaks not installed (go install github.com/zricethezav/gitleaks/v8@latest)", findings: [], ms: 0 };
  const out = path.join(os.tmpdir(), `rankr-gitleaks-${process.pid}-${Date.now()}.json`);
  const r = await run("gitleaks", ["dir", root, "--report-format", "json", "--report-path", out, "--no-banner", "--redact", "--exit-code", "0", "--max-target-megabytes", "5"], { timeoutMs: 600000, offline: true });
  let data = [];
  try { data = JSON.parse(fs.readFileSync(out, "utf8")); fs.unlinkSync(out); } catch { return { tool: "gitleaks", status: "failed", reason: r.stderr.slice(0, 400), findings: [], ms: Date.now() - started }; }
  const base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const findings = data.map((x) => ({
    ruleId: `gitleaks.${x.RuleID}`,
    tool: "gitleaks",
    title: `Hard-coded secret: ${x.Description || x.RuleID}`,
    category: "secrets",
    cwe: "CWE-798",
    severity: /private-key|aws|gcp|stripe|github/.test(x.RuleID) ? "critical" : "high",
    confidence: x.Entropy && x.Entropy < 3 ? "low" : "medium",
    file: rel(base, x.File),
    line: x.StartLine,
    endLine: x.EndLine,
    snippet: String(x.Match || "").slice(0, 200),
    message: `${x.Description} (secret redacted; entropy ${x.Entropy?.toFixed?.(2) ?? "?"})`,
    remediation: "Revoke and rotate the secret, remove it from history, and load it from the environment/secret manager.",
    evidence: { rule: x.RuleID, entropy: x.Entropy },
  }));
  return { tool: "gitleaks", status: "ran", findings, ms: Date.now() - started };
}

// ------------------------------- OSV-Scanner -------------------------------
export async function runOsvScanner(root) {
  const started = Date.now();
  if (!which("osv-scanner")) return { tool: "osv-scanner", status: "skipped", reason: "osv-scanner not installed (go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest)", findings: [], ms: 0 };
  const r = await run("osv-scanner", ["scan", "source", "-r", "--format", "json", "--allow-no-lockfiles", root], { timeoutMs: 600000 });
  let data;
  try { data = JSON.parse(r.stdout); } catch {
    if (/no package sources found|No package sources/i.test(r.stderr + r.stdout)) return { tool: "osv-scanner", status: "ran", findings: [], ms: Date.now() - started, note: "no lockfiles" };
    return { tool: "osv-scanner", status: "failed", reason: (r.stderr || "no JSON").slice(0, 400), findings: [], ms: Date.now() - started };
  }
  const base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const findings = [];
  for (const res of data.results || []) {
    for (const p of res.packages || []) {
      for (const g of p.groups || []) {
        const vulns = (p.vulnerabilities || []).filter((v) => g.ids.includes(v.id));
        const primary = vulns[0] || { id: g.ids[0] };
        const cves = [...new Set(vulns.flatMap((v) => [v.id, ...(v.aliases || [])]).filter((x) => /^CVE-/.test(x)))];
        const score = Number(g.max_severity) || null;
        findings.push(depFinding({
          tool: "osv-scanner", file: rel(base, res.source?.path || ""), pkg: p.package.name, version: p.package.version, ecosystem: p.package.ecosystem,
          vulnId: primary.id, aliases: g.aliases || g.ids, cves, summary: primary.summary || primary.details?.slice(0, 160), score,
          fixed: fixedVersions(primary, p.package.name),
        }));
      }
    }
  }
  return { tool: "osv-scanner", status: "ran", findings, ms: Date.now() - started };
}

export function fixedVersions(v, name) {
  const out = [];
  for (const a of v.affected || []) {
    if (name && a.package?.name !== name) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) out.push(e.fixed);
  }
  return [...new Set(out)];
}

export function depFinding({ tool, file, line, pkg, version, ecosystem, vulnId, aliases = [], cves = [], summary, score, fixed = [] }) {
  const sev = score == null ? "medium" : score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
  return {
    ruleId: `dependency.${vulnId}`,
    tool,
    title: `Vulnerable dependency: ${pkg}@${version} (${cves[0] || vulnId})`,
    category: "vulnerable-dependency",
    cwe: "CWE-1395",
    severity: sev,
    confidence: "high",
    file: file || "(manifest)",
    line: line || 1,
    snippet: `${pkg} ${version}`,
    message: summary || `${pkg}@${version} is affected by ${vulnId}`,
    remediation: fixed.length ? `Upgrade ${pkg} to ${fixed.join(" or ")} or later.` : `No fixed version published for ${pkg}; consider replacing it or applying mitigations.`,
    package: { name: pkg, version, ecosystem },
    knownIds: [...new Set([vulnId, ...aliases, ...cves])],
    cves,
    cvss: score,
    kind: "known-cve",
    evidence: { advisory: vulnId, fixedIn: fixed, versionSource: "lockfile/manifest exact version" },
  };
}

// ------------------------------- Language-specific tools -------------------------------
export async function runBandit(root) {
  const started = Date.now();
  if (!which("bandit")) return { tool: "bandit", status: "skipped", reason: "bandit not installed (pip install bandit)", findings: [], ms: 0 };
  const r = await run("bandit", ["-r", "-f", "json", "-q", "-x", "node_modules,venv,.venv,vendor,tests,test", root], { timeoutMs: 600000, offline: true });
  let data;
  try { data = JSON.parse(r.stdout); } catch { return { tool: "bandit", status: "failed", reason: r.stderr.slice(0, 300), findings: [], ms: Date.now() - started }; }
  const base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const findings = (data.results || []).map((x) => ({
    ruleId: `bandit.${x.test_id}`, tool: "bandit", title: x.test_name.replace(/_/g, " "), category: categoryFromText(`${x.test_name} ${x.issue_text}`),
    cwe: x.issue_cwe?.id ? `CWE-${x.issue_cwe.id}` : undefined, severity: SEV[x.issue_severity] || "low", confidence: CONF[x.issue_confidence] || "low",
    language: "python", file: rel(base, x.filename), line: x.line_number, snippet: String(x.code || "").split("\n").map((l) => l.replace(/^\d+\s?/, "")).join(" ").trim().slice(0, 240), message: x.issue_text, evidence: {},
  }));
  return { tool: "bandit", status: "ran", findings, ms: Date.now() - started };
}

export async function runGosec(root) {
  const started = Date.now();
  if (!which("gosec")) return { tool: "gosec", status: "skipped", reason: "gosec not installed (go install github.com/securego/gosec/v2/cmd/gosec@latest)", findings: [], ms: 0 };
  const r = await run("gosec", ["-fmt=json", "-quiet", "-no-fail", "./..."], { cwd: root, timeoutMs: 600000, offline: true, env: { GOFLAGS: "-mod=mod" } });
  let data;
  try { data = JSON.parse(r.stdout); } catch { return { tool: "gosec", status: "failed", reason: (r.stderr || r.stdout).slice(0, 300), findings: [], ms: Date.now() - started }; }
  const findings = (data.Issues || []).map((x) => ({
    ruleId: `gosec.${x.rule_id}`, tool: "gosec", title: x.details, category: categoryFromText(x.details), cwe: x.cwe?.id ? `CWE-${x.cwe.id}` : undefined,
    severity: SEV[x.severity] || "low", confidence: CONF[x.confidence] || "low", language: "go", file: rel(root, x.file), line: Number(String(x.line).split("-")[0]), snippet: String(x.code || "").replace(/^\d+:\s?/gm, "").trim().slice(0, 240), message: x.details, evidence: {},
  }));
  return { tool: "gosec", status: "ran", findings, ms: Date.now() - started };
}

export async function runBrakeman(root) {
  const started = Date.now();
  if (!which("brakeman")) return { tool: "brakeman", status: "skipped", reason: "brakeman not installed (gem install brakeman)", findings: [], ms: 0 };
  const r = await run("brakeman", ["-q", "-f", "json", "--no-pager", "--force", "--no-exit-on-warn", "--no-exit-on-error", root], { timeoutMs: 600000, offline: true });
  let data;
  try { data = JSON.parse(r.stdout); } catch { return { tool: "brakeman", status: "failed", reason: r.stderr.slice(0, 300), findings: [], ms: Date.now() - started }; }
  const findings = (data.warnings || []).map((x) => ({
    ruleId: `brakeman.${x.check_name}`, tool: "brakeman", title: x.warning_type, category: categoryFromText(x.warning_type), cwe: x.cwe_id?.[0] ? `CWE-${x.cwe_id[0]}` : undefined,
    severity: x.confidence === "High" ? "high" : "medium", confidence: CONF[x.confidence] || "low", language: "ruby", file: x.file, line: x.line, snippet: String(x.code || "").slice(0, 240), message: x.message, evidence: {},
  }));
  return { tool: "brakeman", status: "ran", findings, ms: Date.now() - started };
}

// ------------------------------- CodeQL -------------------------------
const CODEQL_LANGS = { python: "python", javascript: "javascript", typescript: "javascript", go: "go", java: "java", c: "cpp", cpp: "cpp", ruby: "ruby", rust: "rust" };
export async function runCodeQL(root, languages = {}) {
  const started = Date.now();
  const bin = process.env.CODEQL_BIN || which("codeql");
  if (!bin) return { tool: "codeql", status: "skipped", reason: "CodeQL CLI not installed (download the CodeQL bundle from github.com/github/codeql-action/releases and set CODEQL_BIN)", findings: [], ms: 0 };
  const langs = [...new Set(Object.keys(languages).map((l) => CODEQL_LANGS[l]).filter(Boolean))];
  const findings = [];
  const notes = [];
  for (const lang of langs) {
    const db = fs.mkdtempSync(path.join(os.tmpdir(), `rankr-codeql-${lang}-`));
    const buildMode = ["java", "cpp", "rust"].includes(lang) ? ["--build-mode=none"] : [];
    const c = await run(bin, ["database", "create", db, `--language=${lang}`, `--source-root=${root}`, "--overwrite", ...buildMode], { timeoutMs: 1200000 });
    if (c.code !== 0) { notes.push(`${lang}: database create failed: ${c.stderr.slice(-200)}`); continue; }
    const sarif = path.join(db, "out.sarif");
    const a = await run(bin, ["database", "analyze", db, `codeql/${lang}-queries:codeql-suites/${lang}-security-extended.qls`, "--format=sarif-latest", `--output=${sarif}`, "--download"], { timeoutMs: 1800000 });
    if (a.code !== 0) { notes.push(`${lang}: analyze failed: ${a.stderr.slice(-200)}`); continue; }
    findings.push(...sarifToFindings(JSON.parse(fs.readFileSync(sarif, "utf8")), "codeql"));
    fs.rmSync(db, { recursive: true, force: true });
  }
  return { tool: "codeql", status: notes.length && !findings.length ? "failed" : "ran", reason: notes.join("; ") || undefined, findings, ms: Date.now() - started };
}

export function sarifToFindings(sarif, tool) {
  const out = [];
  for (const runx of sarif.runs || []) {
    const rules = new Map((runx.tool?.driver?.rules || []).map((r) => [r.id, r]));
    for (const res of runx.results || []) {
      const rule = rules.get(res.ruleId) || {};
      const loc = res.locations?.[0]?.physicalLocation;
      const tags = rule.properties?.tags || [];
      const cwe = tags.map((t) => t.match(/cwe-0*(\d+)/i)).find(Boolean);
      const sevScore = Number(rule.properties?.["security-severity"]);
      out.push({
        ruleId: `${tool}.${res.ruleId}`, tool, title: rule.shortDescription?.text || res.ruleId, category: categoryFromText(`${res.ruleId} ${rule.shortDescription?.text}`),
        cwe: cwe ? `CWE-${cwe[1]}` : undefined,
        severity: sevScore ? (sevScore >= 9 ? "critical" : sevScore >= 7 ? "high" : sevScore >= 4 ? "medium" : "low") : res.level === "error" ? "high" : "medium",
        confidence: rule.properties?.precision === "very-high" || rule.properties?.precision === "high" ? "high" : "medium",
        file: loc?.artifactLocation?.uri, line: loc?.region?.startLine, endLine: loc?.region?.endLine, snippet: loc?.region?.snippet?.text?.slice(0, 240) || "",
        message: res.message?.text, evidence: { codeFlows: (res.codeFlows || []).length },
      });
    }
  }
  return out;
}

export function toolInventory() {
  const tools = ["semgrep", "gitleaks", "osv-scanner", "bandit", "gosec", "brakeman", "codeql", "docker", "php", "composer"];
  return Object.fromEntries(tools.map((t) => [t, t === "codeql" ? process.env.CODEQL_BIN || which("codeql") : which(t)]));
}
