// Bug bounty program workspace: manual import of scope, exclusions, testing
// restrictions and disclosure requirements; scope enforcement; submission tracking.
//
// Principles enforced in code:
//  * Nothing is in scope until an operator imports it AND confirms authorisation.
//  * Out-of-scope entries always win over in-scope entries.
//  * Public reachability is never treated as permission.
//  * RANKR never submits reports; submission status is recorded manually.
import fs from "node:fs";
import net from "node:net";
import { readJSON, writeJSON, newId, audit } from "../store.js";

export const PLATFORMS = ["hackerone", "bugcrowd", "intigriti", "yeswehack", "wordfence", "patchstack", "private", "other"];
const ASSET_TYPES = ["domain", "wildcard", "url", "ip", "cidr", "wordpress-plugin", "wordpress-theme", "wordpress-core", "source-repo", "package", "mobile-app", "other"];

export function listPrograms() {
  return readJSON("programs", []);
}

export function getProgram(idOrName) {
  const k = String(idOrName).toLowerCase();
  return listPrograms().find((p) => p.id.toLowerCase() === k || p.name.toLowerCase() === k || p.handle?.toLowerCase() === k) || null;
}

function savePrograms(list) {
  writeJSON("programs", list);
}

function normAsset(a) {
  if (typeof a === "string") a = { value: a };
  let type = a.type || a.asset_type;
  const value = String(a.value ?? a.identifier ?? a.asset ?? "").trim();
  if (!value) throw new Error("scope entry without a value");
  if (type) type = String(type).toLowerCase().replace(/_/g, "-");
  const map = { url: "url", "url-type": "url", website: "url", api: "url", "wildcard-type": "wildcard", cidr: "cidr", "ip-address": "ip", "source-code": "source-repo", "other-type": "other", "wp-plugin": "wordpress-plugin", plugin: "wordpress-plugin", theme: "wordpress-theme" };
  type = map[type] || type;
  if (!type || !ASSET_TYPES.includes(type)) {
    if (value.startsWith("*.")) type = "wildcard";
    else if (/^https?:\/\//.test(value)) type = "url";
    else if (/\/\d{1,2}$/.test(value)) type = "cidr";
    else if (net.isIP(value)) type = "ip";
    else type = "domain";
  }
  return { type, value: value.toLowerCase(), notes: a.notes || a.instruction || "", maxSeverity: a.maxSeverity || a.max_severity, bountyEligible: a.bountyEligible ?? a.eligible_for_bounty, constraints: a.constraints };
}

export function validateProgram(p) {
  const errors = [];
  if (!p.name) errors.push("name is required");
  if (!PLATFORMS.includes(String(p.platform || "").toLowerCase())) errors.push(`platform must be one of ${PLATFORMS.join(", ")}`);
  if (!p.scope || !Array.isArray(p.scope.inScope) || !p.scope.inScope.length) errors.push("scope.inScope must list at least one asset");
  return errors;
}

// Parse HackerOne "structured scopes" CSV export.
export function parseHackerOneCsv(text) {
  const rows = text.trim().split(/\r?\n/).map(splitCsv);
  const head = rows.shift().map((h) => h.trim().toLowerCase());
  const col = (r, n) => r[head.indexOf(n)];
  const inScope = [], outOfScope = [];
  for (const r of rows) {
    const entry = { value: col(r, "identifier"), type: col(r, "asset_type"), instruction: col(r, "instruction"), max_severity: col(r, "max_severity"), eligible_for_bounty: col(r, "eligible_for_bounty") === "true" };
    if (col(r, "eligible_for_submission") === "false") outOfScope.push(entry);
    else inScope.push(entry);
  }
  return { inScope, outOfScope };
}

function splitCsv(line) {
  const out = [];
  let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
    else if (c === '"') q = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

export function importProgram(input, { confirmAuthorization = false, operator = process.env.USER || "operator" } = {}) {
  let raw = input;
  if (typeof input === "string") {
    const text = fs.readFileSync(input, "utf8");
    if (input.endsWith(".csv")) raw = { name: input.replace(/^.*\//, "").replace(/\.csv$/, ""), platform: "hackerone", scope: parseHackerOneCsv(text) };
    else raw = JSON.parse(text);
  }
  const errors = validateProgram(raw);
  if (errors.length) throw new Error(`Invalid program: ${errors.join("; ")}`);
  const program = {
    id: raw.id || newId("PRG"),
    name: raw.name,
    handle: raw.handle,
    platform: raw.platform.toLowerCase(),
    url: raw.url,
    scope: {
      inScope: raw.scope.inScope.map(normAsset),
      outOfScope: (raw.scope.outOfScope || []).map(normAsset),
    },
    excludedVulnTypes: (raw.excludedVulnTypes || []).map((x) => String(x).toLowerCase()),
    restrictions: {
      rateLimitRps: Number(raw.restrictions?.rateLimitRps ?? 1),
      maxConcurrent: Number(raw.restrictions?.maxConcurrent ?? 1),
      automatedScanningAllowed: raw.restrictions?.automatedScanningAllowed ?? false,
      requiredHeaders: raw.restrictions?.requiredHeaders || {},
      testAccountsOnly: raw.restrictions?.testAccountsOnly ?? true,
      allowedHoursUtc: raw.restrictions?.allowedHoursUtc || null,
      notes: raw.restrictions?.notes || "",
    },
    disclosure: {
      policy: raw.disclosure?.policy || "coordinated",
      embargoDays: raw.disclosure?.embargoDays ?? 90,
      contact: raw.disclosure?.contact || "",
      requirements: raw.disclosure?.requirements || [],
    },
    authorization: {
      confirmed: !!confirmAuthorization,
      confirmedBy: confirmAuthorization ? operator : null,
      confirmedAt: confirmAuthorization ? new Date().toISOString() : null,
      statement: confirmAuthorization ? "Operator confirmed they are enrolled in this program and accept its rules of engagement." : null,
    },
    importedAt: new Date().toISOString(),
  };
  const list = listPrograms().filter((p) => p.id !== program.id && p.name !== program.name);
  list.push(program);
  savePrograms(list);
  audit("program.import", { program: program.id, name: program.name, platform: program.platform, inScope: program.scope.inScope.length, outOfScope: program.scope.outOfScope.length, authorized: program.authorization.confirmed });
  return program;
}

export function confirmAuthorization(id, operator = process.env.USER || "operator") {
  const list = listPrograms();
  const p = list.find((x) => x.id === id || x.name === id);
  if (!p) throw new Error(`program not found: ${id}`);
  p.authorization = { confirmed: true, confirmedBy: operator, confirmedAt: new Date().toISOString(), statement: "Operator confirmed enrolment and acceptance of the program's rules of engagement." };
  savePrograms(list);
  audit("program.authorize", { program: p.id, operator });
  return p;
}

export function removeProgram(id) {
  const list = listPrograms();
  const next = list.filter((x) => x.id !== id && x.name !== id);
  savePrograms(next);
  audit("program.remove", { program: id });
  return list.length !== next.length;
}

// ---------------- scope matching ----------------
function parseTarget(t) {
  if (typeof t === "object" && t) return t;
  const s = String(t).trim();
  if (/^https?:\/\//i.test(s)) {
    const u = new URL(s);
    return { kind: "url", url: u.href.toLowerCase(), host: u.hostname.toLowerCase().replace(/^\[|\]$/g, ""), path: u.pathname };
  }
  if (net.isIP(s)) return { kind: "host", host: s };
  if (/^(plugin|theme):/.test(s)) { const [k, slug] = s.split(":"); return { kind: `wordpress-${k}`, slug: slug.toLowerCase() }; }
  return { kind: "host", host: s.toLowerCase().replace(/\/.*$/, "") };
}

function ipInCidr(ip, cidr) {
  const [range, bits] = cidr.split("/");
  if (!net.isIPv4(ip) || !net.isIPv4(range)) return false;
  const toInt = (x) => x.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
  const mask = bits === "0" ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}

export function assetMatches(asset, target) {
  const t = parseTarget(target);
  switch (asset.type) {
    case "domain": return !!t.host && t.host === asset.value.replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    case "wildcard": {
      const base = asset.value.replace(/^\*\./, "");
      return !!t.host && t.host.endsWith("." + base);
    }
    case "url": {
      if (!t.host) return false;
      const a = new URL(/^https?:\/\//.test(asset.value) ? asset.value : `https://${asset.value}`);
      if (a.hostname !== t.host) return false;
      const prefix = a.pathname.replace(/\*$/, "");
      return !t.path || t.path.startsWith(prefix) || prefix === "/";
    }
    case "ip": return t.host === asset.value;
    case "cidr": return !!t.host && ipInCidr(t.host, asset.value);
    case "wordpress-plugin": return t.kind === "wordpress-plugin" && (asset.value === "*" || asset.value === t.slug);
    case "wordpress-theme": return t.kind === "wordpress-theme" && (asset.value === "*" || asset.value === t.slug);
    case "source-repo":
    case "package": return t.kind === asset.type && t.value === asset.value;
    default: return false;
  }
}

function constraintsOk(asset, target) {
  const c = asset.constraints;
  if (!c) return { ok: true };
  if (c.minActiveInstalls && typeof target === "object" && target.activeInstalls != null && target.activeInstalls < c.minActiveInstalls) return { ok: false, reason: `requires >= ${c.minActiveInstalls} active installs (target has ${target.activeInstalls})` };
  return { ok: true };
}

export function checkScope(program, target, { vulnClass, action = "passive" } = {}) {
  const p = typeof program === "string" ? getProgram(program) : program;
  if (!p) return { allowed: false, reason: "program not found" };
  for (const a of p.scope.outOfScope) if (assetMatches(a, target)) return { allowed: false, reason: `explicitly out of scope: ${a.type} ${a.value}${a.notes ? " (" + a.notes + ")" : ""}`, matched: a };
  const hit = p.scope.inScope.find((a) => assetMatches(a, target));
  if (!hit) return { allowed: false, reason: "target does not match any in-scope asset" };
  const c = constraintsOk(hit, target);
  if (!c.ok) return { allowed: false, reason: c.reason, matched: hit };
  if (vulnClass && p.excludedVulnTypes.includes(String(vulnClass).toLowerCase())) return { allowed: false, reason: `vulnerability class "${vulnClass}" is excluded by the program`, matched: hit, inScopeAsset: true };
  if (action === "active") {
    if (!p.authorization.confirmed) return { allowed: false, reason: "authorisation has not been confirmed for this program (run: rankr security scope authorize <id>)", matched: hit };
    if (!p.restrictions.automatedScanningAllowed) return { allowed: false, reason: "program does not allow automated testing", matched: hit };
    if (p.restrictions.allowedHoursUtc) {
      const [from, to] = p.restrictions.allowedHoursUtc;
      const h = new Date().getUTCHours();
      if (!(from <= to ? h >= from && h < to : h >= from || h < to)) return { allowed: false, reason: `testing only permitted between ${from}:00 and ${to}:00 UTC`, matched: hit };
    }
  }
  return { allowed: true, reason: `in scope via ${hit.type} ${hit.value}`, matched: hit, program: p.id };
}

// Find which program (if any) authorises a target.
export function scopeFor(target, opts) {
  const results = listPrograms().map((p) => ({ program: p, check: checkScope(p, target, opts) }));
  const allowed = results.find((r) => r.check.allowed);
  return allowed ? { allowed: true, program: allowed.program, reason: allowed.check.reason } : { allowed: false, reason: results.length ? results.map((r) => `${r.program.name}: ${r.check.reason}`).join("; ") : "no programs imported" };
}

export function bountyEligibility(finding) {
  const t = finding.target || {};
  const wpType = t.wpType;
  const target = wpType ? { kind: `wordpress-${wpType}`, slug: t.slug || t.name, activeInstalls: t.activeInstalls } : t.url || t.host || null;
  if (!target) return { eligible: false, reason: "finding has no program-matchable target" };
  for (const p of listPrograms()) {
    const c = checkScope(p, target, { vulnClass: finding.category });
    if (c.allowed) return { eligible: !finding.duplicateOf, program: p.name, programId: p.id, reason: finding.duplicateOf ? "duplicate finding" : c.reason };
    if (c.inScopeAsset) return { eligible: false, program: p.name, reason: c.reason };
  }
  return { eligible: false, reason: "no imported program covers this target" };
}

// ---------------- submissions (manual tracking only) ----------------
export const SUBMISSION_STATES = ["draft", "submitted", "triaged", "needs-more-info", "accepted", "duplicate", "informative", "not-applicable", "resolved", "rewarded", "withdrawn"];
