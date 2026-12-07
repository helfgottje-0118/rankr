#!/usr/bin/env node
// RANKR command-line interface.
//   rankr security scan <path>
//   rankr security wordpress analyze <path|slug>
//   rankr security wordpress fetch <plugin|theme> <slug> [version]
//   rankr security wordpress diff <plugin|theme> <slug> <vulnVersion> <patchedVersion>
//   rankr security cve search <CVE|term>
//   rankr security dependencies <path>
//   rankr security lab <start|stop|status|install-plugin>
//   rankr security verify <FINDING-ID> [--url <lab-or-authorized-url>]
//   rankr security report <FINDING-ID> [--format md|json|html|sarif] [--out file]
//   rankr security scope <list|import|authorize|check|remove|submission>
//   rankr security ai <status|triage FINDING-ID>
//   rankr security findings|dashboard|serve
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

// Node's global fetch ignores HTTPS_PROXY unless this is set (Node >= 22.21).
if (!process.env.NODE_USE_ENV_PROXY) process.env.NODE_USE_ENV_PROXY = "1";
// Silence only the experimental EnvHttpProxyAgent notice; surface all other warnings.
const _emitWarning = process.emitWarning.bind(process);
process.emitWarning = (warning, ...rest) => { const s = String(warning) + " " + JSON.stringify(rest); if (/EnvHttpProxyAgent|UNDICI-EHPA/.test(s)) return; return _emitWarning(warning, ...rest); };

const argv = process.argv.slice(2);
const C = { reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m", red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m", cyan: "\x1b[36m", mag: "\x1b[35m" };
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (col, s) => (useColor ? C[col] + s + C.reset : s);

function parseFlags(args) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--")) {
      const k = args[i].slice(2);
      if (i + 1 < args.length && !args[i + 1].startsWith("--")) { flags[k] = args[++i]; } else flags[k] = true;
    } else pos.push(args[i]);
  }
  return { flags, pos };
}

const sevColor = { critical: "red", high: "red", medium: "yellow", low: "green", info: "dim" };
function sevTag(s) { return c(sevColor[s] || "dim", (s || "?").toUpperCase().padEnd(8)); }
function bandColor(b) { return c(b === "P1" ? "red" : b === "P2" ? "yellow" : "cyan", b || "--"); }

function findingLine(f) {
  const score = String(f.score?.score ?? "?").padStart(3);
  return `${c("bold", score)} ${bandColor(f.score?.band)} ${sevTag(f.severity)} ${c("dim", (f.confidence || "").padEnd(6))} ${c("mag", (f.id || "").padEnd(12))} ${f.kind === "known-cve" ? c("cyan", "[CVE]") : "     "} ${f.category.padEnd(20)} ${f.title.slice(0, 54)}\n      ${c("dim", `${f.file}:${f.line}  verify:${f.verification?.status || "none"}  by:${(f.detectedBy || []).join("+")}`)}`;
}

function die(msg, code = 1) { console.error(c("red", "error: ") + msg); process.exit(code); }

async function main() {
  const [group, ...rest] = argv;
  if (group === "--help" || group === "-h" || !group) return help();
  if (group === "--version" || group === "-v") { console.log("rankr 1.0.0"); return; }
  if (group !== "security") return die(`unknown command group "${group}". Try: rankr security <command>  (run 'rankr --help')`);

  const [cmd, ...args] = rest;
  const { flags, pos } = parseFlags(args);

  switch (cmd) {
    case "scan": return cmdScan(pos, flags);
    case "wordpress": return cmdWordpress(pos, flags);
    case "cve": return cmdCve(pos, flags);
    case "dependencies": case "deps": return cmdDeps(pos, flags);
    case "lab": return cmdLab(pos, flags);
    case "verify": return cmdVerify(pos, flags);
    case "report": return cmdReport(pos, flags);
    case "scope": return cmdScope(pos, flags);
    case "ai": return cmdAi(pos, flags);
    case "findings": return cmdFindings(pos, flags);
    case "dashboard": return cmdDashboard(pos, flags);
    case "test": return cmdTest(pos, flags);
    case "serve": return cmdServe(pos, flags);
    case "tools": return cmdTools();
    case undefined: case "--help": return help();
    default: return die(`unknown security command "${cmd}" (run 'rankr --help')`);
  }
}

function section(t) { console.log("\n" + c("bold", t)); }

async function cmdScan(pos, flags) {
  const target = pos[0] || ".";
  const { scanProject } = await import("../src/security/sast/engine.js");
  console.log(c("dim", `Scanning ${path.resolve(target)} ...`));
  let enrich;
  if (flags.enrich) { const { enrichFindings } = await import("../src/security/enrich.js"); enrich = enrichFindings; }
  const { scan, findings } = await scanProject(target, { tools: flags.tools ? String(flags.tools).split(",") : undefined, codeql: flags.codeql ? true : flags.codeql === "false" ? false : undefined, persist: flags["no-save"] ? false : true, enrich });
  if (flags.ai) await aiTriageAll(findings, scan.root, flags);
  if (flags.format) return output(findings, flags);
  section(`Scan ${scan.id}`);
  console.log(c("dim", `  ${scan.filesAnalyzed} files · ${Object.entries(scan.languages).map(([k, v]) => k + ":" + v).join(" ")} · ${scan.durationMs}ms`));
  for (const t of scan.tools) console.log(`  ${t.status === "ran" ? c("green", "✓") : t.status === "skipped" ? c("yellow", "–") : c("red", "✗")} ${t.tool.padEnd(13)} ${t.status === "ran" ? c("dim", t.findings + " findings, " + t.ms + "ms") : c("dim", t.reason || t.status)}`);
  section(`Findings: ${findings.length}  (${summaryStr(scan.summary)})`);
  for (const f of findings.slice(0, Number(flags.limit) || 40)) console.log(findingLine(f));
  if (findings.length > (Number(flags.limit) || 40)) console.log(c("dim", `  … ${findings.length - (Number(flags.limit) || 40)} more (use --limit or 'rankr security findings')`));
  console.log(c("dim", `\nSaved. Next: rankr security verify <ID> · rankr security report <ID> · rankr security dashboard`));
}

function summaryStr(s) {
  return Object.entries(s.bySeverity || {}).map(([k, v]) => `${v} ${k}`).join(", ");
}

async function cmdWordpress(pos, flags) {
  const sub = pos[0];
  if (sub === "analyze") {
    let target = pos[1];
    if (!target) return die("usage: rankr security wordpress analyze <path|slug> [--version V]");
    const { fetchComponent, analyzeComponent } = await import("../src/security/wordpress/index.js");
    if (!fs.existsSync(target)) {
      // treat as a plugin slug
      const type = flags.theme ? "theme" : "plugin";
      console.log(c("dim", `Fetching ${type} "${target}"${flags.version ? " " + flags.version : " (latest)"} from WordPress.org ...`));
      const f = await fetchComponent(type, target, flags.version);
      target = f.dir; flags.version = f.version;
    }
    console.log(c("dim", `Analyzing ${target} ...`));
    const r = await analyzeComponent(target, { version: flags.version, persist: !flags["no-save"], offline: !!flags.offline, tools: flags.tools ? String(flags.tools).split(",") : undefined });
    if (flags.ai) await aiTriageAll(r.findings, r.component.root || target, flags);
    if (flags.format) return output(r.findings, flags);
    section(`Component: ${r.component.name || r.component.slug} ${r.component.version || ""} (${r.component.type})`);
    console.log(c("dim", `  latest: ${r.component.latestVersion || "?"}  ${r.component.isLatest === false ? c("yellow", "OUTDATED") : r.component.isLatest ? "up-to-date" : ""}  active installs: ${r.component.activeInstalls ?? "?"}`));
    console.log(c("dim", `  AST index: ${r.index.hooks} hooks, ${r.index.functions} functions, ${r.index.methods} methods, ${r.index.phpFiles} PHP files, ${r.index.parseErrors} parse errors`));
    section(`Attack surface: ${r.surface.length} entry points`);
    for (const e of r.surface.slice(0, 18)) console.log(`  ${c("cyan", e.type.padEnd(16))} ${c("dim", (e.auth || e.effectiveAuth || "?").padEnd(13))} ${e.hook}  ${c("dim", e.file + (e.resolved === false ? " [unresolved]" : ""))}`);
    section(`CVE intelligence`);
    for (const s of r.intel.sources) console.log(`  ${s.ok ? c("green", "✓") : c("yellow", "–")} ${s.source.padEnd(14)} ${c("dim", s.error || s.count + " records")}`);
    const conf = r.intel.records.filter((x) => x.match.status === "confirmed");
    if (conf.length) { console.log(c("bold", `  confirmed affecting ${r.component.version}:`)); for (const x of conf.slice(0, 12)) console.log(`    ${c("cyan", x.id)} ${sevTag(x.severity)} ${x.kev ? c("red", "KEV ") : ""}${(x.title || "").slice(0, 70)}`); }
    section(`Findings: ${r.findings.length}  (${summaryStr(r.scan.summary)})`);
    for (const f of r.findings.slice(0, Number(flags.limit) || 30)) console.log(findingLine(f));
    return;
  }
  if (sub === "fetch") {
    const [type, slug, version] = pos.slice(1);
    if (!type || !slug) return die("usage: rankr security wordpress fetch <plugin|theme> <slug> [version]");
    const { fetchComponent } = await import("../src/security/wordpress/index.js");
    const f = await fetchComponent(type, slug, version);
    console.log(`${c("green", "✓")} ${type} ${slug} ${f.version} ${f.cached ? c("dim", "(cached)") : ""}`);
    console.log(c("dim", `  ${f.dir}`));
    return;
  }
  if (sub === "diff") {
    const [type, slug, v1, v2] = pos.slice(1);
    if (!type || !slug || !v1 || !v2) return die("usage: rankr security wordpress diff <plugin|theme> <slug> <vulnVersion> <patchedVersion>");
    const { diffReleases } = await import("../src/security/wordpress/diff.js");
    console.log(c("dim", `Diffing ${slug} ${v1} → ${v2} ...`));
    const d = await diffReleases(type, slug, v1, v2, { offline: !!flags.offline, tools: flags.tools ? String(flags.tools).split(",") : undefined });
    if (flags.format === "json") return console.log(JSON.stringify(d, null, 2));
    section(`Diff ${slug}: ${v1} (vulnerable) → ${v2} (patched)`);
    console.log(c("dim", `  findings ${d.summary.vulnFindings} → ${d.summary.patchedFindings} · ${d.summary.fixedCandidates} fixed candidate(s) · ${d.summary.securityRelevantFiles} security-relevant files changed`));
    if (d.knownCvesInVuln.length) console.log(`  known CVEs in ${v1}: ${d.knownCvesInVuln.map((x) => c("cyan", x.id)).join(", ")}`);
    for (const cand of d.candidates) {
      section(`Likely fix: ${cand.finding.title}`);
      console.log(`  ${cand.finding.category} ${cand.finding.cwe || ""} in ${c("dim", cand.finding.file + ":" + cand.finding.line)}  (RANKR ${cand.finding.score})`);
      if (cand.addedSecurityChecks.length) console.log(`  added security calls in patch: ${c("green", [...new Set(cand.addedSecurityChecks)].join(", "))}`);
      if (cand.hunks[0]) console.log(c("dim", "  patch hunk:\n" + cand.hunks[0].added.map((l) => c("green", "  + " + l.trim())).slice(0, 4).join("\n")));
      if (flags["emit-tests"]) { const out = path.join(process.cwd(), `regression-${slug}-${cand.finding.category}.php`); fs.writeFileSync(out, cand.regressionTest); console.log(c("green", `  wrote regression test: ${out}`)); }
      else console.log(c("dim", `  (run with --emit-tests to write the generated PHPUnit regression test)`));
    }
    return;
  }
  return die("usage: rankr security wordpress <analyze|fetch|diff> ...");
}

async function cmdCve(pos, flags) {
  const [sub, ...terms] = pos;
  if (sub !== "search") return die("usage: rankr security cve search <CVE-ID | term> [--version V] [--software NAME] [--package NAME --ecosystem ECO] [--cwe N] [--severity S] [--wp-plugin SLUG]");
  const { searchVulns } = await import("../src/security/intel/index.js");
  const term = terms.join(" ");
  const q = { limit: Number(flags.limit) || 50, version: flags.version, severity: flags.severity, cwe: flags.cwe, since: flags.since, until: flags.until, software: flags.software, package: flags.package, ecosystem: flags.ecosystem, includeUnaffected: !!flags.all };
  if (flags["wp-plugin"]) { q.wpSlug = flags["wp-plugin"]; q.wpType = "plugin"; }
  else if (flags["wp-theme"]) { q.wpSlug = flags["wp-theme"]; q.wpType = "theme"; }
  if (/^(CVE-\d{4}-\d+|GHSA-[\w-]+)$/i.test(term)) q.cve = term;
  else if (term && !q.software && !q.package && !q.wpSlug) q.software = term;
  console.log(c("dim", "Querying NVD, CVE.org, OSV, GHSA, CISA KEV, EPSS ..."));
  const r = await searchVulns(q);
  if (flags.format === "json") return console.log(JSON.stringify(r, null, 2));
  section("Sources");
  for (const s of r.sources) console.log(`  ${s.ok ? c("green", "✓") : c("yellow", "–")} ${s.source.padEnd(16)} ${c("dim", s.error || (s.count ?? "") + " records" + (s.ms ? ", " + s.ms + "ms" : ""))}`);
  section(`Vulnerabilities: ${r.records.length}`);
  for (const v of r.records.slice(0, Number(flags.limit) || 25)) {
    const st = v.match?.status;
    const tag = st === "confirmed" ? c("red", "CONFIRMED ") : st === "not-affected" ? c("green", "not-affected ") : st === "speculative" ? c("yellow", "speculative ") : "";
    console.log(`  ${c("cyan", v.id.padEnd(18))} ${sevTag(v.severity)} ${v.cvss?.score ? String(v.cvss.score).padStart(4) : "   -"} ${v.kev ? c("red", "KEV ") : ""}${v.epss ? c("dim", "EPSS " + (v.epss.epss * 100).toFixed(0) + "% ") : ""}${tag}`);
    console.log(`      ${(v.title || "").slice(0, 92)}`);
    if (v.match?.reason && (flags.verbose || st)) console.log(c("dim", `      ↳ ${v.match.reason}  [${(v.sources || []).join(", ")}]`));
  }
  if (q.version) console.log(c("dim", `\nConfirmed = version ${q.version} is within a published affected range. Speculative = keyword/name match without version data.`));
}

async function cmdDeps(pos, flags) {
  const target = pos[0] || ".";
  const { scanDependencies } = await import("../src/security/sast/deps.js");
  const { runOsvScanner } = await import("../src/security/sast/tools.js");
  console.log(c("dim", `Inventorying dependencies under ${path.resolve(target)} ...`));
  const [native, osv] = await Promise.all([scanDependencies(target), flags["no-osv-scanner"] ? Promise.resolve({ findings: [], status: "skipped" }) : runOsvScanner(target)]);
  const all = [...native.findings];
  const seen = new Set(all.map((f) => f.knownIds?.[0]));
  for (const f of osv.findings) if (!seen.has(f.knownIds?.[0])) all.push(f);
  if (flags.format === "json") return console.log(JSON.stringify({ dependencies: native.dependencies, findings: all }, null, 2));
  section(`Dependencies: ${native.dependencies?.length || 0} across manifests`);
  const eco = (native.dependencies || []).reduce((m, d) => ((m[d.ecosystem] = (m[d.ecosystem] || 0) + 1), m), {});
  console.log(c("dim", "  " + Object.entries(eco).map(([k, v]) => `${k}:${v}`).join("  ")));
  section(`Vulnerable dependencies: ${all.length}`);
  all.sort((a, b) => (b.cvss || 0) - (a.cvss || 0));
  for (const f of all) console.log(`  ${sevTag(f.severity)} ${c("cyan", (f.cves?.[0] || f.knownIds?.[0] || "").padEnd(18))} ${c("bold", f.package.name)}@${f.package.version} ${c("dim", "→ " + (f.remediation || ""))}`);
  if (!all.length) console.log(c("green", "  none found"));
}

async function cmdLab(pos, flags) {
  const sub = pos[0] || "status";
  const lab = await import("../src/security/lab/index.js");
  if (sub === "start") {
    console.log(c("dim", `Starting isolated lab (profile: ${flags.profile || "default"}) — this can take a few minutes on first run ...`));
    const r = await lab.labStart({ profile: flags.profile || "default", build: flags["no-build"] ? false : true, wait: !flags["no-wait"] });
    section("Lab started");
    for (const [k, v] of Object.entries(r.endpoints)) console.log(`  ${c("cyan", k.padEnd(12))} ${v} ${r.waited[k] === true ? c("green", "ready") : r.waited[k] === false ? c("yellow", "starting") : ""}`);
    console.log(c("dim", "\n  Isolated network, no internet egress, loopback-only. Stop with: rankr security lab stop"));
    return;
  }
  if (sub === "stop") { const r = await lab.labStop({ purge: !flags.keep }); console.log(`${r.stopped ? c("green", "✓") : c("red", "✗")} lab stopped${r.removedVolumes ? " (volumes removed)" : ""}`); return; }
  if (sub === "status") {
    const s = await lab.labStatus();
    if (!s.docker.ok) return die(`Docker unavailable: ${s.docker.error}`);
    section(`Lab (docker ${s.docker.version})`);
    if (!s.services.length) { console.log(c("dim", "  not running — start with: rankr security lab start")); return; }
    for (const svc of s.services) console.log(`  ${/running|up/i.test(svc.state) ? c("green", "●") : c("red", "○")} ${svc.name.padEnd(12)} ${svc.state.padEnd(10)} ${c("dim", (s.health[svc.name] || "") + "  " + (s.endpoints[svc.name] || ""))}`);
    return;
  }
  if (sub === "install-plugin") {
    const [slug, version] = pos.slice(1);
    if (!slug) return die("usage: rankr security lab install-plugin <slug> [version]");
    console.log(c("dim", `Installing ${slug} ${version || "(latest)"} into the lab WordPress ...`));
    const r = await lab.installPluginVersion(slug, version, { activate: !flags["no-activate"] });
    console.log(`${c("green", "✓")} installed ${slug} ${r.installedVersion} ${r.activated ? "(active)" : ""}`);
    console.log(c("dim", `  ${lab.endpoints().wordpress}`));
    return;
  }
  if (sub === "wp-install") { const r = await lab.ensureWordPressInstalled(); console.log(`${c("green", "✓")} WordPress ${r.already ? "already installed" : "installed"} at ${r.base}`); if (r.accounts) console.log(c("dim", `  accounts: ${JSON.stringify(r.accounts)}`)); return; }
  return die("usage: rankr security lab <start|stop|status|install-plugin|wp-install>");
}

async function cmdVerify(pos, flags) {
  const id = pos[0];
  if (!id) return die("usage: rankr security verify <FINDING-ID> [--url <lab-or-authorized-url>]");
  const { verifyFinding } = await import("../src/security/lab/verify.js");
  console.log(c("dim", `Verifying ${id} in the isolated lab ...`));
  const r = await verifyFinding(id, { url: flags.url });
  const col = r.status === "verified" ? "green" : r.status === "not-reproduced" ? "yellow" : "red";
  section(`Verification: ${c(col, r.status.toUpperCase())}`);
  if (r.method) console.log(`  method: ${r.method}`);
  if (r.target) console.log(`  target: ${r.target} ${c("dim", "(" + (r.authorisedBy || "") + ")")}`);
  if (r.evidence) console.log(`  evidence: ${c("dim", JSON.stringify(r.evidence))}`);
  if (r.safety) console.log(c("dim", `  safety: ${r.safety}`));
  if (r.reason) console.log(c("yellow", `  ${r.reason}`));
  if (r.newScore != null) console.log(`  RANKR score now: ${c("bold", r.newScore)}`);
}

async function cmdReport(pos, flags) {
  const id = pos[0];
  if (!id) return die("usage: rankr security report <FINDING-ID> [--format md|json|html|sarif] [--out file]");
  const { getFinding } = await import("../src/security/store.js");
  const { render } = await import("../src/security/report/index.js");
  const f = getFinding(id);
  if (!f) return die(`finding not found: ${id}`);
  const fmt = flags.format || (flags.out ? path.extname(String(flags.out)).slice(1) : "md");
  const text = render(f, fmt === "markdown" ? "md" : fmt, { program: f.bounty?.eligible ? f.bounty.program : undefined });
  if (flags.out) { fs.writeFileSync(flags.out, text); console.log(c("green", `✓ wrote ${fmt.toUpperCase()} report to ${flags.out}`)); }
  else console.log(text);
}

async function cmdScope(pos, flags) {
  const sub = pos[0];
  const P = await import("../src/security/bounty/programs.js");
  if (sub === "list" || !sub) {
    const programs = P.listPrograms();
    section(`Bug bounty programs: ${programs.length}`);
    for (const p of programs) {
      console.log(`  ${c("bold", p.name)} ${c("dim", "(" + p.platform + ", " + p.id + ")")} ${p.authorization.confirmed ? c("green", "✓ authorized") : c("yellow", "⚠ not authorized")}`);
      console.log(c("dim", `    in-scope: ${p.scope.inScope.map((a) => a.type + ":" + a.value).slice(0, 6).join(", ")}${p.scope.inScope.length > 6 ? " …" : ""}`));
      console.log(c("dim", `    out-of-scope: ${p.scope.outOfScope.length} · excluded classes: ${p.excludedVulnTypes.join(", ") || "none"} · rate: ${p.restrictions.rateLimitRps}/s · automated: ${p.restrictions.automatedScanningAllowed}`));
    }
    if (!programs.length) console.log(c("dim", "  none — import with: rankr security scope import <file.json|file.csv> [--authorize]"));
    return;
  }
  if (sub === "import") {
    const file = pos[1];
    if (!file) return die("usage: rankr security scope import <file.json | hackerone.csv> [--authorize]");
    const p = P.importProgram(file, { confirmAuthorization: !!flags.authorize });
    console.log(`${c("green", "✓")} imported ${c("bold", p.name)} (${p.id}) — ${p.scope.inScope.length} in-scope, ${p.scope.outOfScope.length} out-of-scope`);
    console.log(flags.authorize ? c("green", "  authorization confirmed") : c("yellow", "  not yet authorized — active testing is blocked until: rankr security scope authorize " + p.id));
    return;
  }
  if (sub === "authorize") { const p = P.confirmAuthorization(pos[1]); console.log(`${c("green", "✓")} ${p.name} authorized by ${p.authorization.confirmedBy}`); return; }
  if (sub === "remove") { console.log(P.removeProgram(pos[1]) ? c("green", "✓ removed") : c("yellow", "not found")); return; }
  if (sub === "check") {
    const target = pos[1];
    if (!target) return die("usage: rankr security scope check <url|plugin:slug> [--class sqli] [--active]");
    const r = P.scopeFor(target, { vulnClass: flags.class, action: flags.active ? "active" : "passive" });
    console.log(r.allowed ? c("green", `✓ in scope — ${r.reason} (${r.program.name})`) : c("red", `✗ not allowed — ${r.reason}`));
    return;
  }
  if (sub === "submission") {
    const [id, state] = pos.slice(1);
    const { updateFinding, getFinding } = await import("../src/security/store.js");
    if (!id) return die("usage: rankr security scope submission <FINDING-ID> <state> [--program ID] [--ref URL]");
    if (!P.SUBMISSION_STATES.includes(state)) return die(`state must be one of: ${P.SUBMISSION_STATES.join(", ")}`);
    const f = getFinding(id);
    if (!f) return die("finding not found");
    const sub2 = { status: state, program: flags.program || f.bounty?.programId, reference: flags.ref, updatedAt: new Date().toISOString() };
    updateFinding(id, { submission: sub2 });
    const { audit } = await import("../src/security/store.js");
    audit("submission.update", { finding: id, status: state });
    console.log(`${c("green", "✓")} ${id} submission → ${c("bold", state)} ${c("dim", "(RANKR never submits automatically; this records your manual action)")}`);
    return;
  }
  return die("usage: rankr security scope <list|import|authorize|check|remove|submission>");
}

async function cmdAi(pos, flags) {
  const { aiAvailable, triageFinding, applyTriage } = await import("../src/security/ai/index.js");
  const sub = pos[0] || "status";
  if (sub === "status") { const a = await aiAvailable(); console.log(`${a.available ? c("green", "✓ available") : c("yellow", "– unavailable")} provider=${a.provider} model=${a.model || "?"} ${a.host ? "host=" + a.host : ""}`); if (a.reason) console.log(c("dim", "  " + a.reason)); return; }
  if (sub === "triage") {
    const id = pos[1];
    const { getFinding, updateFinding } = await import("../src/security/store.js");
    const f = getFinding(id);
    if (!f) return die("finding not found");
    console.log(c("dim", "Asking the AI engine to triage (advisory only) ..."));
    const t = await triageFinding(f, { root: f.target?.root });
    applyTriage(f, t);
    updateFinding(id, { ai: f.ai, confidence: f.confidence, aiFlag: f.aiFlag, remediation: f.remediation });
    if (!t.ok) return console.log(c("yellow", `  skipped: ${t.reason || t.error}`));
    section(`AI triage (${t.provider}) — advisory, never confirms`);
    console.log(`  verdict: ${c("bold", t.verdict)} (confidence ${t.confidence})`);
    console.log(`  reasoning: ${t.reasoning}`);
    if (t.compensating_control) console.log(`  compensating control: ${t.compensating_control}`);
    if (t.missing_checks?.length) console.log(`  missing checks: ${t.missing_checks.join(", ")}`);
    console.log(`  remediation: ${t.remediation}`);
    return;
  }
  return die("usage: rankr security ai <status|triage FINDING-ID>");
}

async function aiTriageAll(findings, root, flags) {
  const { triageFinding, applyTriage, aiAvailable } = await import("../src/security/ai/index.js");
  const a = await aiAvailable();
  if (!a.available) { console.log(c("yellow", `  AI triage skipped: ${a.reason}`)); return; }
  const top = findings.filter((f) => f.confidence !== "low" || f.score?.score >= 50).slice(0, Number(flags["ai-limit"]) || 15);
  console.log(c("dim", `  AI-triaging ${top.length} findings via ${a.provider} ...`));
  const { updateFinding } = await import("../src/security/store.js");
  for (const f of top) { const t = await triageFinding(f, { root }); applyTriage(f, t); if (f.id) updateFinding(f.id, { ai: f.ai, confidence: f.confidence, aiFlag: f.aiFlag }); if (f.aiFlag) f.score = (await import("../src/security/scoring.js")).computeScore(f); }
}

async function cmdFindings(pos, flags) {
  const { listFindings } = await import("../src/security/store.js");
  let fs2 = listFindings().filter((f) => f.status !== "deleted");
  if (flags.severity) fs2 = fs2.filter((f) => f.severity === flags.severity);
  if (flags.category) fs2 = fs2.filter((f) => f.category === flags.category);
  if (flags.verified) fs2 = fs2.filter((f) => f.verification?.status === "verified");
  if (flags.new) fs2 = fs2.filter((f) => f.kind !== "known-cve");
  if (flags.target) fs2 = fs2.filter((f) => (f.target?.name || "").includes(flags.target));
  if (flags.eligible) fs2 = fs2.filter((f) => f.bounty?.eligible);
  fs2.sort((a, b) => (b.score?.score || 0) - (a.score?.score || 0));
  if (flags.format === "json") return console.log(JSON.stringify(fs2, null, 2));
  section(`Findings: ${fs2.length}`);
  for (const f of fs2.slice(0, Number(flags.limit) || 60)) console.log(findingLine(f));
}

async function cmdDashboard(pos, flags) {
  const { dashboard } = await import("../src/security/dashboard.js");
  const d = dashboard();
  if (flags.format === "json") return console.log(JSON.stringify(d, null, 2));
  const t = d.totals;
  console.log(c("bold", "\n╔══ RANKR Security Research Dashboard ═══════════════════════════╗"));
  console.log(`  findings ${c("bold", t.findings)}   critical ${c("red", t.critical)}   high ${c("red", t.high)}   verified ${c("green", t.verified)}`);
  console.log(`  potential new ${c("yellow", t.potentialNew)}   known CVEs ${c("cyan", t.knownCve)}   WordPress ${t.wordpress}   false positives ${t.falsePositives}   duplicates ${t.duplicates}`);
  section("By severity"); console.log("  " + Object.entries(d.bySeverity).map(([k, v]) => `${sevTag(k)}${v}`).join("   "));
  section("By priority band"); console.log("  " + Object.entries(d.byBand).map(([k, v]) => `${bandColor(k)} ${v}`).join("   "));
  section("CVE intelligence"); console.log(`  with CVE ${d.cveIntelligence.withCve}   in CISA KEV ${c("red", d.cveIntelligence.inKev)}   high EPSS ${d.cveIntelligence.highEpss}`);
  section("Bug bounty workspace"); console.log(`  programs ${d.bountyWorkspace.programs} (${d.bountyWorkspace.authorized} authorized)   eligible findings ${d.bountyWorkspace.eligibleFindings}   submissions ${d.bountyWorkspace.submissions} ${JSON.stringify(d.bountyWorkspace.submissionStatus)}`);
  section("Top findings");
  for (const f of d.topFindings.slice(0, 10)) console.log(`  ${String(f.score).padStart(3)} ${bandColor(f.band)} ${sevTag(f.severity)} ${c("mag", f.id.padEnd(12))} ${f.kind === "known-cve" ? c("cyan", "[CVE] ") : "      "}${f.title.slice(0, 50)} ${c("dim", "verify:" + f.verification)}`);
  section("Recent research");
  for (const s of d.researchHistory.slice(0, 8)) console.log(c("dim", `  ${s.at?.slice(0, 19)} ${(s.type || "").padEnd(18)} ${(s.target || "").padEnd(22)} ${s.findings} findings`));
}

async function output(findings, flags) {
  const { render } = await import("../src/security/report/index.js");
  const text = render(findings, flags.format === "markdown" ? "md" : flags.format);
  if (flags.out) { fs.writeFileSync(flags.out, text); console.log(c("green", `✓ wrote ${flags.out}`)); } else console.log(text);
}

async function cmdTools() {
  const { toolInventory } = await import("../src/security/sast/tools.js");
  const inv = toolInventory();
  section("External tool inventory");
  for (const [k, v] of Object.entries(inv)) console.log(`  ${v ? c("green", "✓") : c("yellow", "–")} ${k.padEnd(14)} ${c("dim", v || "not installed")}`);
  const { aiAvailable } = await import("../src/security/ai/index.js");
  const a = await aiAvailable();
  console.log(`  ${a.available ? c("green", "✓") : c("yellow", "–")} ${"ai(" + a.provider + ")".padEnd(14)} ${c("dim", a.available ? a.model : a.reason)}`);
}

async function cmdTest(pos, flags) {
  const { runAcceptance } = await import("../src/security/test/acceptance.js");
  const r = await runAcceptance({ lab: !flags["no-lab"], online: !flags.offline, filter: pos[0], json: flags.format === "json" });
  if (flags.format === "json") return console.log(JSON.stringify(r, null, 2));
  process.exit(r.failed > 0 ? 1 : 0);
}

async function cmdServe() {
  await import("../src/index.js");
}

function help() {
  console.log(`${c("bold", "RANKR")} — security research & bug bounty platform

${c("bold", "USAGE")}  rankr security <command> [args] [--flags]

${c("bold", "SCANNING")}
  security scan <path>                     Multi-language SAST + secrets + dependencies
  security dependencies <path>             Vulnerable dependency scan (lockfiles → OSV)
  security wordpress analyze <path|slug>   WordPress plugin/theme/core deep analysis
  security wordpress fetch <plugin|theme> <slug> [ver]
  security wordpress diff <plugin|theme> <slug> <vulnVer> <patchedVer> [--emit-tests]

${c("bold", "INTELLIGENCE")}
  security cve search <CVE-ID|term>        Query NVD/CVE.org/OSV/GHSA/KEV/EPSS
      flags: --version --software --package --ecosystem --cwe --severity --wp-plugin

${c("bold", "LAB & VERIFICATION")}
  security lab start|stop|status           Isolated Docker lab (WP, Juice Shop, WebGoat, fixtures)
  security lab install-plugin <slug> [ver] Install a plugin version into the lab
  security verify <FINDING-ID> [--url U]   Reproduce a finding in the lab (or in-scope target)

${c("bold", "BUG BOUNTY")}
  security scope list|import|authorize|check|remove|submission
  security report <FINDING-ID> [--format md|json|html|sarif] [--out FILE]

${c("bold", "AI (optional, advisory)")}
  security ai status | security ai triage <FINDING-ID>

${c("bold", "VIEW / TEST")}
  security findings [--severity --category --verified --new --eligible]
  security dashboard [--format json]
  security tools                           Show installed scanners / AI
  security test [filter] [--no-lab]        Run the acceptance test harness

${c("dim", "Data is stored under RANKR_HOME (default <repo>/.rankr). API keys via env:")}
${c("dim", "  NVD_API_KEY, GITHUB_TOKEN, WPSCAN_API_TOKEN, WORDFENCE_API_KEY,")}
${c("dim", "  ANTHROPIC_API_KEY / OPENAI_API_KEY / OLLAMA_HOST (optional AI).")}`);
}

main().catch((e) => { console.error(c("red", "error: ") + (process.env.RANKR_DEBUG ? e.stack : e.message)); process.exit(1); });
