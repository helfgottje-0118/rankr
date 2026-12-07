// Compare a vulnerable release with its patched release to locate the security fix and
// derive a regression test. Strategy: analyze both versions; a finding that exists in the
// vulnerable version and is gone in the patched version is a likely fixed vulnerability.
// We then show the changed hunks for the affected handler and emit a PHPUnit-style
// regression test skeleton asserting the patched behaviour (added capability/nonce/escape
// checks), plus a lab reproduction recipe.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fetchComponent, analyzeComponent } from "./index.js";
import { fingerprint } from "../sast/engine.js";

const SECURITY_CALLS = /\b(current_user_can|wp_verify_nonce|check_ajax_referer|check_admin_referer|esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses|wp_kses_post|sanitize_text_field|sanitize_key|sanitize_file_name|absint|intval|wpdb->prepare|prepare|is_user_logged_in|wp_check_filetype_and_ext|hash_equals|map_deep|wp_unslash|validate_file|realpath|escapeshellarg)\s*\(/g;

export async function diffReleases(type, slug, vulnVersion, patchedVersion, opts = {}) {
  let vulnDir = opts.vulnDir, patchedDir = opts.patchedDir;
  if (!vulnDir) vulnDir = (await fetchComponent(type, slug, vulnVersion)).dir;
  if (!patchedDir) patchedDir = (await fetchComponent(type, slug, patchedVersion)).dir;

  const [vuln, patched] = await Promise.all([
    analyzeComponent(vulnDir, { version: vulnVersion, persist: false, offline: opts.offline, tools: opts.tools }),
    analyzeComponent(patchedDir, { version: patchedVersion, persist: false, offline: opts.offline, tools: opts.tools }),
  ]);

  const patchedFps = new Set(patched.findings.map((f) => fingerprint({ ...f, target: {} })));
  const fixedFindings = vuln.findings.filter((f) => f.kind !== "known-cve" && !patchedFps.has(fingerprint({ ...f, target: {} })) && (f.score?.score || 0) >= 20);

  // File-level security diff (added/removed security calls per changed file).
  const changes = diffTrees(vulnDir, patchedDir);
  const securityRelevant = changes.filter((c) => c.securityDelta !== 0 || c.addedSecurityCalls.length || c.removedSecurityCalls.length);

  // Pair each fixed finding with the hunk(s) that likely fix it.
  const candidates = fixedFindings.map((f) => {
    const fileChange = changes.find((c) => c.file === f.file) || securityRelevant.find((c) => path.basename(c.file) === path.basename(f.file));
    return {
      finding: slimFinding(f),
      fixedIn: patchedVersion,
      changedFile: fileChange?.file,
      addedSecurityChecks: fileChange?.addedSecurityCalls || [],
      hunks: fileChange ? fileChange.hunks.filter((h) => h.addsSecurity).slice(0, 4) : [],
      regressionTest: regressionTest(f, slug, vulnVersion, patchedVersion),
      labRecipe: labRecipe(f, type, slug, vulnVersion, patchedVersion),
    };
  });

  return {
    type, slug, vulnVersion, patchedVersion,
    summary: {
      vulnFindings: vuln.findings.length, patchedFindings: patched.findings.length,
      fixedCandidates: candidates.length, filesChanged: changes.length, securityRelevantFiles: securityRelevant.length,
    },
    knownCvesInVuln: vuln.findings.filter((f) => f.kind === "known-cve").map((f) => ({ id: f.cves?.[0], title: f.title })),
    candidates,
    securityDiff: securityRelevant.map((c) => ({ file: c.file, status: c.status, addedSecurityCalls: c.addedSecurityCalls, removedSecurityCalls: c.removedSecurityCalls, hunks: c.hunks.filter((h) => h.addsSecurity).length })),
  };
}

function slimFinding(f) {
  return { ruleId: f.ruleId, title: f.title, category: f.category, cwe: f.cwe, severity: f.severity, file: f.file, line: f.line, authRequired: f.authRequired, entrypoint: f.entrypoint, score: f.score?.score, snippet: f.snippet };
}

function securityCalls(text) {
  return (text.match(SECURITY_CALLS) || []).map((s) => s.replace(/\s*\($/, ""));
}

function diffTrees(a, b) {
  const files = new Set();
  const list = (root) => { const out = []; const stack = [root]; while (stack.length) { const d = stack.pop(); let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; } for (const e of ents) { const p = path.join(d, e.name); if (e.isDirectory()) stack.push(p); else if (/\.(php|inc|js)$/.test(e.name)) out.push(path.relative(root, p)); } } return out; };
  for (const f of list(a)) files.add(f);
  for (const f of list(b)) files.add(f);
  const changes = [];
  for (const rel of files) {
    const pa = path.join(a, rel), pb = path.join(b, rel);
    const ea = fs.existsSync(pa), eb = fs.existsSync(pb);
    const ta = ea ? safeRead(pa) : "";
    const tb = eb ? safeRead(pb) : "";
    if (ta === tb) continue;
    const sa = securityCalls(ta), sb = securityCalls(tb);
    const added = countDiff(sb, sa);
    const removed = countDiff(sa, sb);
    const d = spawnSync("diff", ["-u", "-U2", ea ? pa : "/dev/null", eb ? pb : "/dev/null"], { encoding: "utf8", maxBuffer: 5e6 });
    changes.push({
      file: rel, status: !ea ? "added" : !eb ? "removed" : "modified",
      addedSecurityCalls: added, removedSecurityCalls: removed, securityDelta: added.length - removed.length,
      hunks: parseHunks(d.stdout),
    });
  }
  return changes.sort((x, y) => y.securityDelta - x.securityDelta);
}

function countDiff(a, b) {
  const count = (arr) => arr.reduce((m, x) => ((m[x] = (m[x] || 0) + 1), m), {});
  const ca = count(a), cb = count(b);
  const out = [];
  for (const k of Object.keys(ca)) { const n = ca[k] - (cb[k] || 0); for (let i = 0; i < n; i++) out.push(k); }
  return out;
}

function parseHunks(diff) {
  const hunks = [];
  let cur = null;
  for (const line of String(diff).split("\n")) {
    if (line.startsWith("@@")) { if (cur) hunks.push(cur); cur = { header: line, added: [], removed: [], addsSecurity: false }; continue; }
    if (!cur) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) { cur.added.push(line.slice(1)); if (SECURITY_CALLS.test(line)) cur.addsSecurity = true; }
    else if (line.startsWith("-") && !line.startsWith("---")) cur.removed.push(line.slice(1));
  }
  if (cur) hunks.push(cur);
  return hunks;
}

function safeRead(p) { try { return fs.readFileSync(p, "utf8"); } catch { return ""; } }

// ---------------- generated regression test ----------------
function regressionTest(f, slug, vulnV, patchedV) {
  const cls = `${pascal(slug)}_${pascal(f.category)}_${(f.entrypoint?.action || "handler").replace(/[^\w]/g, "_")}_Test`;
  const action = f.entrypoint?.action || "the handler";
  const assertion = {
    "access-control": `// Unauthenticated/low-privileged request must be rejected after the fix.\n        wp_set_current_user( self::\$subscriber_id );\n        \$this->expectException( WPAjaxDieStopException::class );\n        \$this->_handleAjax( '${action}' );`,
    csrf: `// Request without a valid nonce must be rejected after the fix.\n        \$_REQUEST['_wpnonce'] = 'invalid';\n        \$this->expectException( WPAjaxDieStopException::class );\n        \$this->_handleAjax( '${action}' );`,
    xss: `\$out = do_shortcode( '[${(f.entrypoint?.hook || "").replace("shortcode:", "")} title="<script>alert(1)</script>"]' );\n        \$this->assertStringNotContainsString( '<script>', \$out );`,
    sqli: `// The fixed code must use a prepared statement; a quote in input must not break the query.\n        \$result = \$this->call_handler( array( 'id' => "1' OR '1'='1" ) );\n        \$this->assertNotWpError( \$result );\n        global \$wpdb;\n        \$this->assertStringContainsString( '%d', \$wpdb->last_query_prepared_format ?? '' );`,
    "file-upload": `// A .php upload must be rejected by the patched validation.\n        \$res = \$this->upload_via_handler( 'shell.php', '<?php echo 1;' );\n        \$this->assertWPError( \$res );`,
  }[f.category] || `\$this->markTestIncomplete( 'Fill in a request that exercised ${f.ruleId} in ${vulnV}.' );`;
  return `<?php
/**
 * Regression test for ${f.title}
 * Fixed in ${slug} ${patchedV} (vulnerable: ${vulnV}). ${f.cwe || ""} ${(f.cves || []).join(", ")}
 * Generated by RANKR from a vulnerable/patched diff — review and complete the request setup.
 */
class ${cls} extends WP_Ajax_UnitTestCase {
    public function test_${f.category.replace(/-/g, "_")}_is_fixed() {
        ${assertion}
    }
}`;
}

function labRecipe(f, type, slug, vulnV, patchedV) {
  return {
    description: `Reproduce ${f.title} in the isolated lab against ${slug} ${vulnV}, then confirm ${patchedV} is not affected.`,
    steps: [
      `rankr security lab start`,
      `rankr security lab install-plugin ${slug} ${vulnV}`,
      `# exercise ${f.entrypoint?.type || "the endpoint"} "${f.entrypoint?.action || f.entrypoint?.hook || f.file}" with a synthetic ${f.authRequired || "unauthenticated"} account`,
      `rankr security lab install-plugin ${slug} ${patchedV}`,
      `# repeat the request and confirm it is now rejected`,
      `rankr security lab stop`,
    ],
    expected: `In ${vulnV} the request succeeds (vulnerability present); in ${patchedV} it is rejected (fix confirmed).`,
  };
}

const pascal = (s) => String(s).replace(/(^|[^a-z0-9])([a-z0-9])/gi, (_, __, c) => c.toUpperCase());
