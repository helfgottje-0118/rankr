// RANKR acceptance harness.
//
// Measures detection quality against labeled fixtures and (optionally) historical
// WordPress CVEs inside the isolated lab. Reports true positives, false positives,
// false negatives, precision/recall/F1, scan duration, duplicate detection, report
// accuracy (schema validity of MD/JSON/HTML/SARIF) and scope enforcement.
//
// Integrity: results are measured, never asserted. Each check is PASS / FAIL / SKIP /
// BLOCKED with the reason. Nothing is fabricated; a check that could not run (no Docker,
// offline) is BLOCKED, not silently passed.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeSource } from "../sast/native.js";
import { runSemgrep } from "../sast/tools.js";
import { languageOf } from "../sast/languages.js";
import { computeScore } from "../scoring.js";
import { render, toSarif } from "../report/index.js";
import { VULN_EXPECT, PATCHED_FIXED, CLEAN_FORBID, WP_CVE_CASES } from "./groundtruth.js";
import { checkScope, importProgram, assetMatches } from "../bounty/programs.js";
import { findSimilar } from "../bounty/duplicates.js";
import { inRange, compareVersions } from "../version.js";

const FIX = fileURLToPath(new URL("./fixtures", import.meta.url));
const C = { g: "\x1b[32m", r: "\x1b[31m", y: "\x1b[33m", d: "\x1b[2m", b: "\x1b[1m", x: "\x1b[0m" };
const color = process.stdout.isTTY && !process.env.NO_COLOR;
const col = (k, s) => (color ? C[k] + s + C.x : s);

// Semgrep is run ONCE per fixture directory (not per file) and its results cached by
// basename — per-file invocation was the harness's dominant cost.
const semgrepDirCache = new Map();
async function semgrepByFile(dir) {
  if (semgrepDirCache.has(dir)) return semgrepDirCache.get(dir);
  const byFile = new Map();
  const r = await runSemgrep(dir);
  if (r.status === "ran") for (const f of r.findings) {
    const base = path.basename(f.file);
    if (!byFile.has(base)) byFile.set(base, new Set());
    byFile.get(base).add(f.category);
  }
  semgrepDirCache.set(dir, byFile);
  return byFile;
}

async function categoriesFor(file, { semgrep = false } = {}) {
  const lang = languageOf(file);
  const src = fs.readFileSync(file, "utf8");
  const cats = new Set(analyzeSource(src, lang, path.basename(file)).map((f) => f.category));
  if (semgrep) {
    const byFile = await semgrepByFile(path.dirname(file));
    for (const cat of byFile.get(path.basename(file)) || []) cats.add(cat);
  }
  return cats;
}

export async function runAcceptance({ lab = true, online = true, filter, json = false, semgrep = true } = {}) {
  const t0 = Date.now();
  const checks = [];
  const metrics = { tp: 0, fp: 0, fn: 0, tn: 0 };
  const log = (...a) => { if (!json) console.log(...a); };
  const record = (name, status, detail) => { checks.push({ name, status, detail }); if (!json) log(`  ${status === "PASS" ? col("g", "PASS") : status === "FAIL" ? col("r", "FAIL") : status === "SKIP" ? col("d", "SKIP") : col("y", "BLOCK")} ${name}${detail ? col("d", "  — " + detail) : ""}`); };
  const want = (s) => !filter || s.toLowerCase().includes(filter.toLowerCase());

  // 1) Detection on vulnerable fixtures (true positives / false negatives).
  if (want("detection")) {
    log(col("b", "\n▸ Detection — vulnerable fixtures (true positives)"));
    for (const [fname, expect] of Object.entries(VULN_EXPECT)) {
      const cats = await categoriesFor(path.join(FIX, "vuln", fname), { semgrep });
      for (const e of expect) {
        if (cats.has(e)) { metrics.tp++; record(`vuln/${fname} detects ${e}`, "PASS"); }
        else { metrics.fn++; record(`vuln/${fname} detects ${e}`, "FAIL", `missed (reported: ${[...cats].join(",") || "none"})`); }
      }
    }
  }

  // 2) Clean fixtures (false positives / true negatives).
  if (want("falsepositive") || want("clean")) {
    log(col("b", "\n▸ False positives — clean fixtures (safe idioms must not alert)"));
    for (const [fname, forbid] of Object.entries(CLEAN_FORBID)) {
      const cats = await categoriesFor(path.join(FIX, "clean", fname), { semgrep });
      const hits = forbid.filter((c) => cats.has(c));
      if (hits.length) { metrics.fp += hits.length; record(`clean/${fname} stays quiet`, "FAIL", `false positive: ${hits.join(",")}`); }
      else { metrics.tn += forbid.length; record(`clean/${fname} stays quiet`, "PASS"); }
    }
  }

  // 3) Patched counterparts (the fix removes the finding).
  if (want("patched") || want("regression")) {
    log(col("b", "\n▸ Regression — patched counterparts must not reproduce the finding"));
    for (const [fname, fixed] of Object.entries(PATCHED_FIXED)) {
      const cats = await categoriesFor(path.join(FIX, "patched", fname), { semgrep });
      const still = fixed.filter((c) => cats.has(c));
      if (still.length) record(`patched/${fname} no longer flags ${fixed.join(",")}`, "FAIL", `still reports ${still.join(",")}`);
      else record(`patched/${fname} no longer flags ${fixed.join(",")}`, "PASS");
    }
  }

  // 4) Version-range math (confirmed vs not-affected).
  if (want("version")) {
    log(col("b", "\n▸ Version range evaluation"));
    const cases = [
      ["5.8.2", { introduced: "5.8", fixed: "5.8.3" }, true],
      ["5.8.3", { introduced: "5.8", fixed: "5.8.3" }, false],
      ["4.9.0", { introduced: "5.8", fixed: "5.8.3" }, false],
      ["1.2.3", { lastAffected: "1.2.3" }, true],
      ["1.2.4", { lastAffected: "1.2.3" }, false],
    ];
    for (const [v, range, exp] of cases) {
      const got = inRange(v, range);
      record(`inRange(${v}, ${JSON.stringify(range)}) = ${exp}`, got === exp ? "PASS" : "FAIL", got === exp ? "" : `got ${got}`);
    }
    record(`compareVersions(2.0.0, 2.0.0-beta) > 0`, compareVersions("2.0.0", "2.0.0-beta") > 0 ? "PASS" : "FAIL");
  }

  // 5) Scope enforcement.
  if (want("scope")) {
    log(col("b", "\n▸ Scope enforcement"));
    const prog = {
      name: "__acceptance__", platform: "hackerone",
      scope: { inScope: [{ type: "wildcard", value: "*.example.com" }, { type: "wordpress-plugin", value: "acme-forms" }], outOfScope: [{ type: "domain", value: "admin.example.com" }] },
      excludedVulnTypes: ["open-redirect"], restrictions: { automatedScanningAllowed: true },
    };
    const p = importProgram(prog, { confirmAuthorization: true });
    const sc = (t, o) => checkScope(p, t, o).allowed;
    record("in-scope wildcard app.example.com allowed", sc("https://app.example.com/x") ? "PASS" : "FAIL");
    record("out-of-scope admin.example.com denied", !sc("https://admin.example.com/") ? "PASS" : "FAIL");
    record("unrelated evil.com denied", !sc("https://evil.com/") ? "PASS" : "FAIL");
    record("excluded class open-redirect denied", !sc("https://app.example.com/", { vulnClass: "open-redirect" }) ? "PASS" : "FAIL");
    record("in-scope plugin acme-forms allowed", sc("plugin:acme-forms") ? "PASS" : "FAIL");
    record("active testing blocked without authorization", (() => { const p2 = importProgram({ ...prog, name: "__accept2__", restrictions: { automatedScanningAllowed: true } }, { confirmAuthorization: false }); return !checkScope(p2, "https://app.example.com/", { action: "active" }).allowed; })() ? "PASS" : "FAIL");
    const { removeProgram } = await import("../bounty/programs.js");
    removeProgram(p.id); removeProgram("__accept2__");
  }

  // 6) Scoring monotonicity + caps.
  if (want("scoring") || want("score")) {
    log(col("b", "\n▸ Scoring model"));
    const base = { category: "sqli", severity: "high", confidence: "high", cvss: 8.8, reachability: "source-to-sink", authRequired: "none", kind: "potential-new" };
    const unverified = computeScore(base).score;
    const verified = computeScore({ ...base, verification: { status: "verified" } }).score;
    record("lab verification raises the score", verified > unverified ? "PASS" : "FAIL", `${unverified} → ${verified}`);
    record("AI-only evidence capped at 40", computeScore({ ...base, evidenceType: "ai-only" }).score <= 40 ? "PASS" : "FAIL");
    record("false-positive scores 0", computeScore({ ...base, status: "false-positive" }).score === 0 ? "PASS" : "FAIL");
    record("unauthenticated scores higher than admin-only", computeScore(base).score > computeScore({ ...base, authRequired: "administrator" }).score ? "PASS" : "FAIL");
    record("KEV raises threat-intel factor", computeScore({ ...base, kev: { dateAdded: "2022-01-01" } }).score > unverified ? "PASS" : "FAIL");
  }

  // 7) Duplicate detection.
  if (want("duplicate")) {
    log(col("b", "\n▸ Duplicate detection"));
    const a = { id: "A", category: "sqli", cwe: "CWE-89", file: "x.php", snippet: "$wpdb->query(\"SELECT * FROM t WHERE id=$id\")", submission: { status: "submitted" } };
    const b = { id: "B", category: "sqli", cwe: "CWE-89", file: "x.php", snippet: "$wpdb->query( \"SELECT * FROM t WHERE id = $id\" )" };
    const sim = findSimilar(b, [a]);
    record("near-duplicate detected across whitespace", sim.length && sim[0].similarity >= 0.6 ? "PASS" : "FAIL", `sim ${sim[0]?.similarity}`);
    const c = { id: "C", category: "xss", cwe: "CWE-79", file: "y.php", snippet: "echo $_GET['q']" };
    record("unrelated finding not a duplicate", findSimilar(c, [a]).length === 0 ? "PASS" : "FAIL");
  }

  // 8) Report accuracy (every format renders and SARIF validates structurally).
  if (want("report")) {
    log(col("b", "\n▸ Report rendering"));
    const f = { id: "RF-TEST", ruleId: "rankr.php.sqli.wpdb", title: "SQL injection", category: "sqli", cwe: "CWE-89", severity: "high", confidence: "high", file: "x.php", line: 3, snippet: "q", message: "m", cves: ["CVE-2022-21661"], fingerprint: "abc", kind: "potential-new", target: { name: "demo", version: "1.0" }, score: computeScore({ category: "sqli", severity: "high", confidence: "high", cvss: 8.8 }) };
    for (const fmt of ["md", "json", "html", "sarif"]) {
      try {
        const out = render(f, fmt);
        let ok = out.length > 50;
        if (fmt === "json" || fmt === "sarif") { const j = JSON.parse(out); if (fmt === "sarif") ok = j.version === "2.1.0" && j.runs[0].results.length === 1 && j.runs[0].tool.driver.rules.length === 1; }
        if (fmt === "html") ok = /<html/.test(out) && out.includes("SQL injection");
        if (fmt === "md") ok = out.includes("# SQL injection") && out.includes("RANKR score breakdown");
        record(`render ${fmt.toUpperCase()}`, ok ? "PASS" : "FAIL");
      } catch (e) { record(`render ${fmt.toUpperCase()}`, "FAIL", e.message); }
    }
    const sarif = toSarif([f, { ...f, id: "RF-2", ruleId: "rankr.x", severity: "low" }]);
    record("SARIF multi-result aggregation", sarif.runs[0].results.length === 2 ? "PASS" : "FAIL");
  }

  // 9) WordPress CVE regression (lab + online).
  if (want("wordpress") && online) {
    log(col("b", "\n▸ WordPress historical CVE regression"));
    const { fetchComponent, analyzeComponent, correlate } = await import("../wordpress/index.js");
    for (const t of WP_CVE_CASES) {
      try {
        const fv = await fetchComponent(t.type, t.slug, t.vulnerable);
        const rv = await analyzeComponent(fv.dir, { version: t.vulnerable, persist: false });
        const vulnHasCve = rv.findings.some((f) => (f.cves || []).includes(t.cve)) || rv.intel.records.some((r) => r.id === t.cve && r.match.status === "confirmed");
        record(`${t.slug} ${t.vulnerable} correlates ${t.cve} (confirmed)`, vulnHasCve ? "PASS" : "FAIL");
        const fp = await fetchComponent(t.type, t.slug, t.patched);
        const rp = await analyzeComponent(fp.dir, { version: t.patched, persist: false });
        const patchedHasCve = rp.intel.records.some((r) => r.id === t.cve && r.match.status === "confirmed");
        record(`${t.slug} ${t.patched} no longer confirmed-affected by ${t.cve}`, !patchedHasCve ? "PASS" : "FAIL", patchedHasCve ? "still confirmed" : `patched version excluded`);
      } catch (e) { record(`${t.slug} ${t.cve} regression`, "BLOCK", e.message); }
    }
  } else if (want("wordpress")) record("WordPress CVE regression", "BLOCK", "offline mode");

  // 10) Lab verification round-trip (vulnerable reproduces, patched does not).
  if (want("lab") && lab) {
    log(col("b", "\n▸ Lab verification round-trip (isolated)"));
    const { dockerAvailable, labStart, labStatus, endpoints } = await import("../lab/index.js");
    const { PROBES, isLabTarget } = await import("../lab/verify.js");
    const avail = dockerAvailable();
    if (!avail.ok) record("lab round-trip", "BLOCK", `Docker unavailable: ${avail.error}`);
    else {
      const st = await labStatus();
      let base = endpoints()["vuln-php"].replace(/\/+$/, "");
      if (st.health?.["vuln-php"] !== "reachable") {
        try { await labStart({ profile: "default", wait: true, build: true }); } catch (e) { record("lab start", "BLOCK", e.message); }
      }
      const st2 = await labStatus();
      if (st2.health?.["vuln-php"] === "reachable") {
        record("lab target isolated to loopback", isLabTarget(base + "/") ? "PASS" : "FAIL");
        for (const cls of ["sqli", "xss", "cmdi", "path-traversal", "access-control", "file-upload"]) {
          try { const r = await PROBES[cls](base); record(`lab reproduces ${cls}`, r.reproduced ? "PASS" : "FAIL", r.oracle); } catch (e) { record(`lab reproduces ${cls}`, "BLOCK", e.message); }
        }
        // patched SQLi endpoint must NOT be bypassable
        try {
          const r = await PROBES.sqli(base + "/safe");
          record("patched endpoint resists SQLi bypass", !r.reproduced ? "PASS" : "FAIL");
        } catch (e) { record("patched endpoint resists SQLi bypass", "BLOCK", e.message); }
      } else record("lab round-trip", "BLOCK", "vuln-php not reachable (start the lab)");
    }
  } else if (want("lab")) record("lab round-trip", "SKIP", "lab disabled (--no-lab)");

  // ---- metrics ----
  const precision = metrics.tp + metrics.fp ? metrics.tp / (metrics.tp + metrics.fp) : 1;
  const recall = metrics.tp + metrics.fn ? metrics.tp / (metrics.tp + metrics.fn) : 1;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  const passed = checks.filter((c) => c.status === "PASS").length;
  const failed = checks.filter((c) => c.status === "FAIL").length;
  const skipped = checks.filter((c) => c.status === "SKIP").length;
  const blocked = checks.filter((c) => c.status === "BLOCK").length;
  const summary = {
    passed, failed, skipped, blocked, total: checks.length,
    detection: { ...metrics, precision: round(precision), recall: round(recall), f1: round(f1) },
    durationMs: Date.now() - t0,
  };
  if (!json) {
    log(col("b", "\n▸ Summary"));
    log(`  checks: ${col("g", passed + " passed")}, ${failed ? col("r", failed + " failed") : "0 failed"}, ${skipped} skipped, ${blocked ? col("y", blocked + " blocked") : "0 blocked"}`);
    log(`  detection: TP=${metrics.tp} FP=${metrics.fp} FN=${metrics.fn} TN=${metrics.tn}  precision=${round(precision)} recall=${round(recall)} F1=${round(f1)}`);
    log(`  duration: ${summary.durationMs}ms`);
    log(col("d", `  (BLOCK = could not run, e.g. Docker/offline — not counted as pass or fail)`));
  }
  return { summary, checks, ...summary };
}

function round(n) { return Math.round(n * 1000) / 1000; }
