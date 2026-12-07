// Optional AI analysis engine. Provider is chosen by env:
//   RANKR_AI_PROVIDER = ollama | anthropic | openai   (default: ollama if reachable)
//   ANTHROPIC_API_KEY / OPENAI_API_KEY / OLLAMA_HOST (default http://127.0.0.1:11434)
//   RANKR_AI_MODEL overrides the per-provider default.
//
// Hard rule: AI output is advisory. It can lower a finding's confidence or explain it, but
// it NEVER promotes a finding to "confirmed". A finding supported only by AI is tagged
// evidenceType="ai-only" and capped at RVPS 40. All model calls go through the normal
// HTTPS proxy; code is sent only to the configured provider the operator chose.
import { audit } from "../store.js";

const DEFAULTS = { anthropic: "claude-opus-4-8", openai: "gpt-4o-mini", ollama: "llama3.1" };

export function aiConfig() {
  const provider = process.env.RANKR_AI_PROVIDER || (process.env.ANTHROPIC_API_KEY ? "anthropic" : process.env.OPENAI_API_KEY ? "openai" : "ollama");
  return {
    provider,
    model: process.env.RANKR_AI_MODEL || DEFAULTS[provider],
    ollamaHost: process.env.OLLAMA_HOST || "http://127.0.0.1:11434",
    hasKey: provider === "ollama" || !!(provider === "anthropic" ? process.env.ANTHROPIC_API_KEY : process.env.OPENAI_API_KEY),
  };
}

export async function aiAvailable() {
  const c = aiConfig();
  if (c.provider !== "ollama") return { available: c.hasKey, provider: c.provider, model: c.model, reason: c.hasKey ? null : `${c.provider === "anthropic" ? "ANTHROPIC_API_KEY" : "OPENAI_API_KEY"} not set` };
  try {
    const r = await fetch(`${c.ollamaHost}/api/tags`, { signal: AbortSignal.timeout(2500) });
    return { available: r.ok, provider: "ollama", model: c.model, host: c.ollamaHost, reason: r.ok ? null : `Ollama responded ${r.status}` };
  } catch (e) {
    return { available: false, provider: "ollama", model: c.model, host: c.ollamaHost, reason: `Ollama not reachable (${e.message}); start it with 'ollama serve' or set RANKR_AI_PROVIDER=anthropic|openai` };
  }
}

async function complete(system, user, { json = false, maxTokens = 1200 } = {}) {
  const c = aiConfig();
  if (!c.hasKey && c.provider !== "ollama") throw new Error(`AI provider ${c.provider} has no API key`);
  if (c.provider === "anthropic") {
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST", headers: { "x-api-key": process.env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model: c.model, max_tokens: maxTokens, system, messages: [{ role: "user", content: user + (json ? "\n\nRespond with a single JSON object only." : "") }] }),
      signal: AbortSignal.timeout(60000),
    });
    if (!r.ok) throw new Error(`Anthropic API ${r.status}: ${(await r.text()).slice(0, 200)}`);
    return (await r.json()).content.map((b) => b.text || "").join("");
  }
  if (c.provider === "openai") {
    const r = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST", headers: { authorization: `Bearer ${process.env.OPENAI_API_KEY}`, "content-type": "application/json" },
      body: JSON.stringify({ model: c.model, max_tokens: maxTokens, messages: [{ role: "system", content: system }, { role: "user", content: user }], ...(json ? { response_format: { type: "json_object" } } : {}) }),
      signal: AbortSignal.timeout(60000),
    });
    if (!r.ok) throw new Error(`OpenAI API ${r.status}: ${(await r.text()).slice(0, 200)}`);
    return (await r.json()).choices[0].message.content;
  }
  // ollama
  const r = await fetch(`${c.ollamaHost}/api/chat`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: c.model, stream: false, ...(json ? { format: "json" } : {}), options: { temperature: 0.1, num_predict: maxTokens }, messages: [{ role: "system", content: system }, { role: "user", content: user }] }),
    signal: AbortSignal.timeout(120000),
  });
  if (!r.ok) throw new Error(`Ollama ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return (await r.json()).message.content;
}

function parseJson(text) {
  const m = text.match(/\{[\s\S]*\}/);
  if (!m) throw new Error("no JSON in model response");
  return JSON.parse(m[0]);
}

const SYSTEM = `You are a precise application security code reviewer assisting a human researcher.
Rules you must follow:
- Base every statement strictly on the code you are shown. Do not invent functions, routes or data flows.
- You are triaging a STATIC finding. Decide if it is a true positive, needs more context, or is likely a false positive.
- A compensating control (sanitizer, capability check, prepared statement, allow-list) you can see in the code can make it a false positive; say which line.
- Never declare a vulnerability "confirmed" — only a controlled reproduction can do that. Use "likely true positive" at most.
- Be concise and concrete. Cite line numbers from the snippet when possible.`;

function snippetContext(finding) {
  const lines = [];
  lines.push(`Finding: ${finding.title}`);
  lines.push(`Rule: ${finding.ruleId}  Class: ${finding.category}  CWE: ${finding.cwe || "n/a"}  Severity: ${finding.severity}  Detector confidence: ${finding.confidence}`);
  lines.push(`File: ${finding.file}:${finding.line}  Language: ${finding.language || "?"}`);
  if (finding.entrypoint) lines.push(`Entry point: ${finding.entrypoint.type} ${finding.entrypoint.hook || ""} (auth: ${finding.authRequired})`);
  if (finding.evidence?.flow) lines.push(`Detector data flow: ${finding.evidence.flow}`);
  lines.push(`Detector message: ${finding.message}`);
  if (finding.codeContext) lines.push(`\nCode:\n${finding.codeContext}`);
  else if (finding.snippet) lines.push(`\nSnippet:\n${finding.snippet}`);
  return lines.join("\n");
}

// Attach +/- N lines of real source for the model to reason over.
import fs from "node:fs";
import path from "node:path";
export function withCodeContext(finding, root, radius = 12) {
  try {
    const file = path.resolve(root || finding.target?.root || ".", finding.file);
    const src = fs.readFileSync(file, "utf8").split("\n");
    const from = Math.max(0, (finding.line || 1) - 1 - radius);
    const to = Math.min(src.length, (finding.line || 1) + radius);
    finding.codeContext = src.slice(from, to).map((l, i) => `${from + i + 1}: ${l}`).join("\n");
  } catch {}
  return finding;
}

export async function triageFinding(finding, { root } = {}) {
  const avail = await aiAvailable();
  if (!avail.available) return { ok: false, skipped: true, reason: avail.reason, provider: avail.provider };
  withCodeContext(finding, root);
  const prompt = `${snippetContext(finding)}

Return JSON: {
 "verdict": "likely-true-positive" | "needs-context" | "likely-false-positive",
 "confidence": 0.0-1.0,
 "reasoning": "one or two sentences grounded in the code",
 "missing_checks": ["security checks that appear absent"],
 "compensating_control": "line + description, or null",
 "impact": "what an attacker could do if exploitable",
 "remediation": "specific fix",
 "suggested_regression_test": "one sentence describing a test that would catch a regression"
}`;
  try {
    const raw = await complete(SYSTEM, prompt, { json: true });
    const j = parseJson(raw);
    audit("ai.triage", { finding: finding.id, provider: avail.provider, verdict: j.verdict });
    return { ok: true, provider: avail.provider, model: avail.model, ...j };
  } catch (e) {
    return { ok: false, error: e.message, provider: avail.provider };
  }
}

// Fold an AI triage into a finding WITHOUT ever increasing confirmation.
export function applyTriage(finding, triage) {
  if (!triage?.ok) { finding.ai = { skipped: true, reason: triage?.reason || triage?.error }; return finding; }
  finding.ai = { provider: triage.provider, verdict: triage.verdict, reasoning: triage.reasoning, missingChecks: triage.missing_checks, compensatingControl: triage.compensating_control, impact: triage.impact, remediation: triage.remediation, suggestedTest: triage.suggested_regression_test };
  if (triage.verdict === "likely-false-positive" && triage.confidence >= 0.7) {
    finding.aiFlag = "possible-false-positive";
    if (finding.confidence === "high") finding.confidence = "medium";
    else if (finding.confidence === "medium") finding.confidence = "low";
  }
  if (!finding.remediation && triage.remediation) finding.remediation = triage.remediation;
  return finding;
}

export async function explainPatch(diffText, { context = "" } = {}) {
  const avail = await aiAvailable();
  if (!avail.available) return { ok: false, reason: avail.reason };
  try {
    const raw = await complete("You explain security-relevant code changes to a researcher. Ground every claim in the diff.",
      `Explain what security issue this change fixes, if any. ${context}\n\nDiff:\n${diffText.slice(0, 8000)}\n\nReturn JSON: {"fixes_security_issue": true|false|"unclear", "vulnerability_class": "...", "explanation": "...", "root_cause": "...", "regression_test_idea": "..."}`,
      { json: true });
    return { ok: true, provider: avail.provider, ...parseJson(raw) };
  } catch (e) { return { ok: false, error: e.message }; }
}

export { complete as _complete };
