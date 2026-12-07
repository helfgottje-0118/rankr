// Vulnerability report generation: Markdown, JSON, HTML and SARIF 2.1.0.
import { explainScore } from "../scoring.js";

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

export function reportObject(finding, { program } = {}) {
  const f = finding;
  const known = f.kind === "known-cve";
  return {
    id: f.id,
    title: f.title,
    classification: known ? "previously-documented-cve" : "potential-new-vulnerability",
    severity: f.severity,
    confidence: f.confidence,
    rankrScore: f.score?.score,
    rankrBand: f.score?.band,
    cwe: f.cwe,
    cves: f.cves || [],
    knownIds: f.knownIds || [],
    kev: f.kev || null,
    epss: f.epss || null,
    affected: {
      software: f.target?.name,
      version: f.target?.version,
      versionStatus: f.versionStatus || (known ? "confirmed" : "present-in-analyzed-code"),
      ecosystem: f.package?.ecosystem,
    },
    location: { file: f.file, line: f.line, endLine: f.endLine, function: f.entrypoint?.handler },
    entrypoint: f.entrypoint || null,
    authRequired: f.authRequired,
    reachability: f.reachability,
    technical: f.message,
    snippet: f.snippet,
    evidence: f.evidence || {},
    verification: f.verification || { status: "not-attempted" },
    reproduction: reproSteps(f),
    impact: f.ai?.impact || impactText(f),
    remediation: f.remediation || f.ai?.remediation,
    scoreBreakdown: f.score?.breakdown,
    ai: f.ai || null,
    bounty: f.bounty || null,
    duplicateOf: f.duplicateOf || null,
    detectedBy: f.detectedBy,
    firstSeen: f.firstSeen,
    program: program || null,
  };
}

function reproSteps(f) {
  if (f.verification?.status === "verified") {
    return { method: f.verification.method, target: f.verification.target, evidence: f.verification.evidence, safety: f.verification.safety, note: "Reproduced in the RANKR isolated laboratory against synthetic data." };
  }
  if (f.kind === "known-cve") return { note: "Published vulnerability; see referenced advisory for reproduction details.", references: f.evidence?.references };
  return { note: "Not yet reproduced. Suggested controlled reproduction:", steps: [`Stand up the target in the RANKR lab`, `Exercise ${f.entrypoint ? `${f.entrypoint.type} ${f.entrypoint.hook || ""}` : `${f.file}:${f.line}`} with a ${f.authRequired || "suitable"} synthetic account`, `Observe the ${f.category} behaviour described above`], suggestedTest: f.ai?.suggestedTest };
}

function impactText(f) {
  const map = {
    sqli: "An attacker could read, modify or delete database contents, and in some configurations read files or execute code.",
    xss: "An attacker could run script in a victim's browser to steal sessions, perform actions as the victim, or deface content.",
    cmdi: "An attacker could execute arbitrary operating-system commands on the server (full server compromise).",
    "path-traversal": "An attacker could read or write files outside the intended directory, potentially leaking secrets or achieving code execution.",
    ssrf: "An attacker could make the server issue requests to internal services or cloud metadata endpoints.",
    deserialization: "An attacker could instantiate arbitrary objects, frequently leading to remote code execution.",
    "access-control": "An attacker could perform actions or access data beyond their privilege level.",
    csrf: "An attacker could cause a logged-in user to perform state-changing actions without their intent.",
    "file-upload": "An attacker could upload an executable file and run arbitrary code on the server.",
    secrets: "Exposed credentials could be used to access the associated service directly.",
    crypto: "Weak cryptography could allow an attacker to recover secrets or forge data.",
    "code-injection": "An attacker could execute arbitrary code in the application runtime.",
  };
  return map[f.category] || "Review the finding to determine the concrete security impact in context.";
}

// ---------------- Markdown ----------------
export function toMarkdown(finding, opts = {}) {
  const r = reportObject(finding, opts);
  const L = [];
  L.push(`# ${r.title}`);
  L.push("");
  L.push(`> **${r.classification === "previously-documented-cve" ? "Previously documented CVE" : "Potential new vulnerability"}** — this is ${r.classification === "previously-documented-cve" ? "a known, published issue affecting the analysed version" : "a candidate finding discovered by RANKR; it is not a confirmed CVE"}.`);
  L.push("");
  L.push("| | |");
  L.push("|---|---|");
  L.push(`| **RANKR score** | ${r.rankrScore}/100 (${r.rankrBand}) |`);
  L.push(`| **Severity** | ${r.severity} |`);
  L.push(`| **Confidence** | ${r.confidence}${finding.aiFlag ? " (AI: possible false positive)" : ""} |`);
  L.push(`| **CWE** | ${r.cwe || "—"} |`);
  if (r.cves.length) L.push(`| **Related CVEs** | ${r.cves.join(", ")} |`);
  if (r.kev) L.push(`| **CISA KEV** | Yes — added ${r.kev.dateAdded}${r.kev.ransomware === "Known" ? " (known ransomware use)" : ""} |`);
  if (r.epss) L.push(`| **EPSS** | ${(r.epss.epss * 100).toFixed(1)}% (pct ${(r.epss.percentile * 100).toFixed(0)}) |`);
  L.push(`| **Affected software** | ${r.affected.software || "—"} ${r.affected.version || ""} (${r.affected.versionStatus}) |`);
  L.push(`| **Location** | \`${r.location.file}:${r.location.line}\`${r.location.function ? ` in \`${r.location.function}\`` : ""} |`);
  if (r.entrypoint) L.push(`| **Entry point** | ${r.entrypoint.type} \`${r.entrypoint.hook || r.entrypoint.action || ""}\` |`);
  L.push(`| **Privilege required** | ${r.authRequired} |`);
  L.push(`| **Reachability** | ${r.reachability} |`);
  L.push(`| **Verification** | ${r.verification.status} |`);
  L.push(`| **Detected by** | ${(r.detectedBy || []).join(", ")} |`);
  L.push("");
  L.push("## Technical description");
  L.push("");
  L.push(r.technical || "");
  if (r.snippet) { L.push(""); L.push("```"); L.push(r.snippet); L.push("```"); }
  if (r.evidence?.flow) { L.push(""); L.push(`**Data flow:** \`${r.evidence.flow}\``); }
  L.push("");
  L.push("## Controlled reproduction");
  L.push("");
  if (r.reproduction.steps) { r.reproduction.steps.forEach((s, i) => L.push(`${i + 1}. ${s}`)); if (r.reproduction.suggestedTest) L.push(`\nSuggested regression test: ${r.reproduction.suggestedTest}`); }
  else L.push(r.reproduction.note);
  if (r.verification.status === "verified") {
    L.push("");
    L.push("### Laboratory evidence");
    L.push(`- Method: ${r.verification.method}`);
    L.push(`- Target: \`${r.verification.target}\` (isolated lab)`);
    L.push(`- Evidence: \`${JSON.stringify(r.verification.evidence)}\``);
    L.push(`- Safety: ${r.verification.safety}`);
  }
  L.push("");
  L.push("## Security impact");
  L.push("");
  L.push(r.impact);
  L.push("");
  L.push("## Recommended remediation");
  L.push("");
  L.push(r.remediation || "Apply standard remediation for this vulnerability class.");
  if (r.ai) {
    L.push("");
    L.push("## AI analysis (advisory)");
    L.push(`_Provider: ${r.ai.provider}. AI output never confirms a vulnerability._`);
    L.push("");
    if (r.ai.verdict) L.push(`- Verdict: **${r.ai.verdict}**`);
    if (r.ai.reasoning) L.push(`- Reasoning: ${r.ai.reasoning}`);
    if (r.ai.compensatingControl) L.push(`- Compensating control: ${r.ai.compensatingControl}`);
  }
  L.push("");
  L.push("## RANKR score breakdown");
  L.push("");
  L.push("```");
  L.push(explainScore(finding.score));
  L.push("```");
  if (r.program) { L.push(""); L.push(`## Bug bounty program`); L.push(`In scope of **${r.program}**. This report is prepared for manual submission; RANKR does not submit automatically.`); }
  L.push("");
  L.push("---");
  L.push(`_RANKR finding ${r.id} • generated ${new Date().toISOString()} • classification: ${r.classification}_`);
  return L.join("\n");
}

// ---------------- HTML ----------------
export function toHtml(finding, opts = {}) {
  const r = reportObject(finding, opts);
  const sevColor = { critical: "#a8071a", high: "#d4380d", medium: "#ad6800", low: "#389e0d", info: "#555" }[r.severity] || "#555";
  const rows = (obj) => Object.entries(obj).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`).join("");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(r.title)} — RANKR ${esc(r.id)}</title>
<style>
body{font:15px/1.6 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.5rem;border-bottom:3px solid ${sevColor};padding-bottom:.3rem}
.badge{display:inline-block;padding:.15rem .5rem;border-radius:4px;color:#fff;background:${sevColor};font-size:.8rem;font-weight:600}
.score{font-size:2rem;font-weight:700;color:${sevColor}}
table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}th{background:#fafafa;width:30%}
pre{background:#0d1117;color:#c9d1d9;padding:1rem;border-radius:6px;overflow:auto;font-size:13px}
.tag{background:#eef;border:1px solid #cce;border-radius:3px;padding:0 .3rem;font-size:.8rem}
.note{background:#fffbe6;border:1px solid #ffe58f;padding:.6rem 1rem;border-radius:6px}
.verified{color:#237804;font-weight:600}
</style></head><body>
<p class="badge">${esc(r.severity.toUpperCase())}</p> <span class="tag">${esc(r.classification)}</span>
<h1>${esc(r.title)}</h1>
<p><span class="score">${r.rankrScore}</span>/100 &middot; band ${esc(r.rankrBand)} &middot; confidence ${esc(r.confidence)} &middot; verification <span class="${r.verification.status === "verified" ? "verified" : ""}">${esc(r.verification.status)}</span></p>
<div class="note">${r.classification === "previously-documented-cve" ? "Previously documented CVE affecting the analysed version." : "Potential new vulnerability discovered by RANKR — a candidate finding, not a confirmed CVE."}</div>
<h2>Summary</h2><table>
<tr><th>CWE</th><td>${esc(r.cwe || "—")}</td></tr>
${r.cves.length ? `<tr><th>Related CVEs</th><td>${esc(r.cves.join(", "))}</td></tr>` : ""}
${r.kev ? `<tr><th>CISA KEV</th><td>Yes (added ${esc(r.kev.dateAdded)})</td></tr>` : ""}
${r.epss ? `<tr><th>EPSS</th><td>${(r.epss.epss * 100).toFixed(1)}%</td></tr>` : ""}
<tr><th>Affected</th><td>${esc(r.affected.software || "—")} ${esc(r.affected.version || "")} <span class="tag">${esc(r.affected.versionStatus)}</span></td></tr>
<tr><th>Location</th><td><code>${esc(r.location.file)}:${esc(r.location.line)}</code></td></tr>
${r.entrypoint ? `<tr><th>Entry point</th><td>${esc(r.entrypoint.type)} ${esc(r.entrypoint.hook || r.entrypoint.action || "")}</td></tr>` : ""}
<tr><th>Privilege</th><td>${esc(r.authRequired)}</td></tr>
<tr><th>Detected by</th><td>${esc((r.detectedBy || []).join(", "))}</td></tr>
</table>
<h2>Technical description</h2><p>${esc(r.technical)}</p>
${r.snippet ? `<pre>${esc(r.snippet)}</pre>` : ""}
${r.evidence?.flow ? `<p><strong>Data flow:</strong> <code>${esc(r.evidence.flow)}</code></p>` : ""}
<h2>Controlled reproduction</h2>
${r.reproduction.steps ? `<ol>${r.reproduction.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : `<p>${esc(r.reproduction.note)}</p>`}
${r.verification.status === "verified" ? `<h3>Laboratory evidence</h3><table><tr><th>Method</th><td>${esc(r.verification.method)}</td></tr><tr><th>Target</th><td><code>${esc(r.verification.target)}</code></td></tr><tr><th>Evidence</th><td><code>${esc(JSON.stringify(r.verification.evidence))}</code></td></tr><tr><th>Safety</th><td>${esc(r.verification.safety)}</td></tr></table>` : ""}
<h2>Security impact</h2><p>${esc(r.impact)}</p>
<h2>Recommended remediation</h2><p>${esc(r.remediation || "")}</p>
${r.ai ? `<h2>AI analysis (advisory)</h2><p><em>Provider: ${esc(r.ai.provider)} — never confirms a vulnerability.</em></p><table>${rows({ verdict: r.ai.verdict, reasoning: r.ai.reasoning, compensatingControl: r.ai.compensatingControl })}</table>` : ""}
<h2>RANKR score breakdown</h2><pre>${esc(explainScore(finding.score))}</pre>
<hr><p style="color:#888;font-size:.85rem">RANKR finding ${esc(r.id)} &middot; generated ${new Date().toISOString()}</p>
</body></html>`;
}

// ---------------- SARIF 2.1.0 ----------------
export function toSarif(findings, { toolVersion = "1.0" } = {}) {
  const list = Array.isArray(findings) ? findings : [findings];
  const ruleMap = new Map();
  for (const f of list) if (!ruleMap.has(f.ruleId)) ruleMap.set(f.ruleId, f);
  const rules = [...ruleMap.values()].map((f) => ({
    id: f.ruleId,
    name: f.ruleId.replace(/[^A-Za-z0-9]/g, ""),
    shortDescription: { text: f.title },
    fullDescription: { text: f.message || f.title },
    helpUri: f.cwe ? `https://cwe.mitre.org/data/definitions/${String(f.cwe).replace("CWE-", "")}.html` : undefined,
    properties: { category: f.category, "security-severity": String(cvssOf(f)), tags: ["security", f.category, ...(f.cwe ? [f.cwe.toLowerCase()] : [])] },
    defaultConfiguration: { level: sarifLevel(f.severity) },
  }));
  const sevRank = { critical: 3, high: 2, medium: 1, low: 0, info: 0 };
  const results = list.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    rank: f.score?.score,
    message: { text: `${f.title}. ${f.message || ""}`.trim() },
    locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line || 1, endLine: f.endLine || f.line || 1, snippet: f.snippet ? { text: f.snippet } : undefined } } }],
    partialFingerprints: { rankrFingerprint: f.fingerprint },
    properties: {
      rankrScore: f.score?.score, rankrBand: f.score?.band, confidence: f.confidence, cwe: f.cwe,
      cves: f.cves, kev: !!f.kev, epss: f.epss?.epss, verification: f.verification?.status,
      classification: f.kind === "known-cve" ? "previously-documented-cve" : "potential-new-vulnerability",
      authRequired: f.authRequired, reachability: f.reachability, detectedBy: f.detectedBy,
    },
  }));
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "RANKR", version: toolVersion, informationUri: "https://github.com/helfgottje-0118/rankr", rules } },
      results,
      properties: { generatedAt: new Date().toISOString() },
    }],
  };
}

function sarifLevel(sev) {
  return { critical: "error", high: "error", medium: "warning", low: "note", info: "note" }[sev] || "warning";
}
function cvssOf(f) {
  return typeof f.cvss === "number" ? f.cvss : f.cvss?.score ?? { critical: 9.5, high: 7.8, medium: 5.5, low: 3.1 }[f.severity] ?? 5;
}

export function render(findings, format, opts = {}) {
  const one = Array.isArray(findings) ? findings[0] : findings;
  switch (format) {
    case "json": return JSON.stringify(Array.isArray(findings) ? findings.map((f) => reportObject(f, opts)) : reportObject(one, opts), null, 2);
    case "sarif": return JSON.stringify(toSarif(findings, opts), null, 2);
    case "html": return toHtml(one, opts);
    case "md":
    case "markdown": return Array.isArray(findings) && findings.length > 1 ? findings.map((f) => toMarkdown(f, opts)).join("\n\n---\n\n") : toMarkdown(one, opts);
    default: throw new Error(`unknown format: ${format} (use md, json, html, sarif)`);
  }
}
