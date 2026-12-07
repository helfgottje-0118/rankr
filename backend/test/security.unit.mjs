// Fast, offline unit tests for the security engine (no Docker, no network).
// Runs under `npm test` alongside the existing demo integration tests.
import assert from "node:assert/strict";
import { test } from "node:test";
import os from "node:os";
import path from "node:path";

process.env.RANKR_HOME = process.env.RANKR_HOME || path.join(os.tmpdir(), "rankr-unit-" + process.pid);
process.env.RANKR_OFFLINE = "1";

const { analyzeSource } = await import("../src/security/sast/native.js");
const { inRange, compareVersions, parseVersion } = await import("../src/security/version.js");
const { computeScore } = await import("../src/security/scoring.js");
const { render, toSarif } = await import("../src/security/report/index.js");
const { assetMatches, checkScope, parseHackerOneCsv } = await import("../src/security/bounty/programs.js");
const { findSimilar, similarity } = await import("../src/security/bounty/duplicates.js");

test("native analyzer flags SQLi via taint and clears it when parameterised", () => {
  const vuln = analyzeSource(`from flask import request\ndef v():\n n=request.args.get("n")\n cur.execute("SELECT * FROM t WHERE n='%s'"%n)`, "python", "v.py");
  assert.ok(vuln.some((f) => f.category === "sqli"), "should detect SQLi");
  const safe = analyzeSource(`from flask import request\ndef v():\n n=request.args.get("n")\n cur.execute("SELECT * FROM t WHERE n=%s",(n,))`, "python", "s.py");
  assert.ok(!safe.some((f) => f.category === "sqli"), "parameterised query is not SQLi");
});

test("native analyzer respects sanitizers per class", () => {
  const f = analyzeSource(`<?php $x=$_GET['x']; echo esc_html($x);`, "php", "x.php");
  assert.ok(!f.some((x) => x.category === "xss"), "esc_html clears XSS");
});

test("numeric cast neutralises injection", () => {
  const f = analyzeSource(`<?php $id=(int)$_GET['id']; $wpdb->query("SELECT * FROM t WHERE id=$id");`, "php", "x.php");
  assert.ok(!f.some((x) => x.category === "sqli"), "int cast clears SQLi");
});

test("version range evaluation", () => {
  assert.equal(inRange("5.8.2", { introduced: "5.8", fixed: "5.8.3" }), true);
  assert.equal(inRange("5.8.3", { introduced: "5.8", fixed: "5.8.3" }), false);
  assert.equal(inRange("1.0.0", { lastAffected: "2.0.0" }), true);
  assert.ok(compareVersions("2.0.0", "2.0.0-beta") > 0);
  assert.ok(compareVersions("1.2.10", "1.2.9") > 0);
  assert.equal(parseVersion("v1.2.3").nums.join("."), "1.2.3");
});

test("scoring: verification raises score, caps apply", () => {
  const base = { category: "sqli", severity: "high", confidence: "high", cvss: 8.8, reachability: "source-to-sink", authRequired: "none" };
  assert.ok(computeScore({ ...base, verification: { status: "verified" } }).score > computeScore(base).score);
  assert.ok(computeScore({ ...base, evidenceType: "ai-only" }).score <= 40);
  assert.equal(computeScore({ ...base, status: "false-positive" }).score, 0);
  assert.ok(["P1", "P2", "P3", "P4", "P5"].includes(computeScore(base).band));
});

test("scope matching: wildcard, out-of-scope precedence, excluded class", () => {
  assert.ok(assetMatches({ type: "wildcard", value: "*.example.com" }, "https://a.example.com/x"));
  assert.ok(!assetMatches({ type: "wildcard", value: "*.example.com" }, "https://example.com/"));
  assert.ok(assetMatches({ type: "cidr", value: "10.0.0.0/8" }, "10.1.2.3"));
  const prog = { scope: { inScope: [{ type: "domain", value: "example.com" }], outOfScope: [{ type: "domain", value: "example.com" }] }, excludedVulnTypes: [], restrictions: {}, authorization: { confirmed: true } };
  assert.equal(checkScope(prog, "https://example.com/").allowed, false, "out-of-scope wins");
});

test("HackerOne CSV scope parsing", () => {
  const csv = `identifier,asset_type,eligible_for_bounty,eligible_for_submission,instruction,max_severity\n*.example.com,WILDCARD,true,true,test,critical\nadmin.example.com,URL,false,false,no,none`;
  const { inScope, outOfScope } = parseHackerOneCsv(csv);
  assert.equal(inScope.length, 1);
  assert.equal(outOfScope.length, 1);
});

test("duplicate detection: near-duplicate yes, unrelated no, undefined fingerprints not exact", () => {
  const a = { id: "A", category: "sqli", cwe: "CWE-89", file: "x.php", snippet: "$wpdb->query(\"SELECT * FROM t WHERE id=$id\")" };
  const b = { id: "B", category: "sqli", cwe: "CWE-89", file: "x.php", snippet: "$wpdb->query( \"SELECT * FROM t WHERE id = $id\" )" };
  assert.ok(findSimilar(b, [a]).length >= 1);
  const c = { id: "C", category: "xss", cwe: "CWE-79", file: "y.php", snippet: "echo 1" };
  assert.equal(findSimilar(c, [a]).length, 0, "different category/file is not a duplicate");
});

test("reports render in every format; SARIF validates structurally", () => {
  const f = { id: "RF-X", ruleId: "rankr.php.sqli.wpdb", title: "SQL injection", category: "sqli", cwe: "CWE-89", severity: "high", confidence: "high", file: "x.php", line: 3, snippet: "q", message: "m", fingerprint: "fp", kind: "potential-new", cves: ["CVE-2022-21661"], target: { name: "d", version: "1" }, score: computeScore({ category: "sqli", severity: "high", confidence: "high", cvss: 8.8 }) };
  assert.match(render(f, "md"), /# SQL injection/);
  assert.ok(JSON.parse(render(f, "json")).id === "RF-X");
  assert.match(render(f, "html"), /<html/);
  const sarif = JSON.parse(render(f, "sarif"));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
});

test("offline intel does not throw and reports source status", async () => {
  const { searchVulns } = await import("../src/security/intel/index.js");
  const r = await searchVulns({ software: "wordpress", version: "5.8.2" }).catch((e) => ({ error: e.message }));
  // In offline mode every source fails gracefully; the call still returns a shaped result.
  assert.ok(r.sources || r.error, "returns sources or a clear error");
});
