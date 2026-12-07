import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import express from "express";
import { fetchKev } from "./kev.js";
import { sources, mergeSnapshots, reviewMarketplaceFinding, snapshot, stale, discoverHackerOne } from "./marketplace.js";
import { investigate } from "./investigation.js";

const statuses = ["Confirmed", "Likely affected", "Potential", "Informational", "Security hardening",
  "False positive", "Not applicable", "Unable to verify", "Not tested"];
const severities = ["Unrated", "Info", "Low", "Medium", "High", "Critical"];
const platforms = Object.keys(sources);
const reportStates = ["Draft", "Approved", "Submitted", "Accepted", "Rejected", "Duplicate"];
const cvePattern = /^CVE-\d{4}-\d{4,}$/;

function invalid(message) {
  throw Object.assign(new Error(message), { status: 400 });
}

function field(value, label, required = false) {
  if (value == null && !required) return "";
  if (typeof value !== "string" || value.length > 8000 || (required && !value.trim())) {
    invalid(`Invalid ${label}.`);
  }
  return value.trim();
}

function choice(value, options, label) {
  if (!options.includes(value)) invalid(`Invalid ${label}.`);
  return value;
}

export function assetOrigin(value) {
  let url;
  try { url = new URL(field(value, "asset origin", true)); } catch { invalid("Enter an HTTP(S) origin."); }
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash || url.hostname.includes("*")) {
    invalid("Enter an exact HTTP(S) origin without credentials, paths, wildcards or query strings.");
  }
  return url.origin;
}

function lines(value) {
  return [...new Set(field(value, "list").split(/\r?\n/).map(item => item.trim()).filter(Boolean))];
}

export function scopeStatus(program, origin) {
  if (program.outOfScope.includes(origin)) return "Out of scope";
  if (!program.reviewed || !program.inScope.includes(origin)) return "Manual scope review required";
  return "In recorded scope";
}

export function classifyFinding(input) {
  const status = choice(input.status, statuses, "classification");
  const finding = { status, severity: choice(input.severity, severities, "severity") };
  for (const key of ["title", "category", "summary", "explanation", "evidence", "source", "impact",
    "severityReason", "remediation", "references", "limitations", "reviewReason", "cwe"]) {
    finding[key] = field(input[key], key, ["title", "category"].includes(key));
  }
  finding.cve = field(input.cve, "CVE").toUpperCase();
  if (finding.cve && !cvePattern.test(finding.cve)) invalid("Invalid CVE ID.");
  if (status === "Confirmed" && (input.evidenceType !== "Manual verification" ||
      !finding.evidence || !finding.source || !finding.impact || !finding.reviewReason)) {
    invalid("Confirmation requires manual verification, attributed evidence, demonstrated impact and a review rationale.");
  }
  finding.evidenceType = choice(input.evidenceType, ["Observation", "Version match", "Manual verification"], "evidence type");
  return finding;
}

export function eligibility(finding, program, duplicate) {
  if (finding.investigation?.status === "Patched or mitigated") return "Required behavior absent";
  const scope = scopeStatus(program, finding.asset);
  if (scope !== "In recorded scope") return scope;
  if (program.excluded.some(item => item.toLowerCase() === finding.category.toLowerCase()) ||
      (program.eligible.length && !program.eligible.some(item => item.toLowerCase() === finding.category.toLowerCase()))) {
    return "Excluded by recorded policy";
  }
  if (duplicate) return "Previously identified within Rankr";
  if (["Informational", "Security hardening"].includes(finding.status)) return "Informational only";
  if (!finding.impact) return "Missing demonstrated impact";
  return finding.status === "Confirmed" ? "Ready for manual report review" : "Insufficiently supported";
}

const digest = value => createHash("sha256").update(value).digest();
const escapeHtml = value => value.replace(/[&<>"']/g, char =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
const md = value => escapeHtml(value).replace(/[\\`*_{}\[\]()#+.!|~-]/g, "\\$&");

export function report(finding, program, format) {
  const sections = {
    "Affected asset": finding.asset,
    "Program": program.name,
    "Recorded scope": scopeStatus(program, finding.asset),
    "Policy reference": program.source,
    "Report state": finding.reportState,
    "Classification": finding.status,
    "Category": finding.category,
    "Severity": finding.severity,
    "Executive summary": finding.summary,
    "Technical explanation": finding.explanation,
    "Evidence": finding.evidence,
    "Evidence source": finding.source,
    "Demonstrated impact": finding.impact,
    "Severity justification": finding.severityReason,
    "CVE": finding.cve,
    "CWE": finding.cwe,
    "Remediation": finding.remediation,
    "References": finding.references,
    "Limitations": finding.limitations,
    "Manual review rationale": finding.reviewReason,
    ...(finding.investigation ? {
      "Investigation": finding.investigation.status,
      "Inventory": Object.values(finding.investigation.inventory).filter(Boolean).join(" · "),
      "Advisory applicability": finding.investigation.advisoryApplicability,
      "Configuration applicability": finding.investigation.configurationApplicability,
      "Prerequisites": finding.investigation.prerequisites.join("\n"),
      "Advisory analysis": finding.investigation.analysis,
      "Advisory references": finding.investigation.references.join("\n"),
      "Missing evidence": finding.investigation.evidenceMissing.join("\n"),
      "Laboratory coverage": finding.investigation.lab,
      "Target verification": finding.investigation.targetVerification,
    } : {}),
  };
  if (format === "json") return JSON.stringify({ title: finding.title, sections }, null, 2);
  if (format === "html") return `<!doctype html><html lang="en"><meta charset="utf-8"><title>${escapeHtml(finding.title)}</title>
<h1>${escapeHtml(finding.title)}</h1>${Object.entries(sections).map(([key, value]) =>
    `<h2>${key}</h2><pre style="white-space:pre-wrap">${escapeHtml(value || "Unrecorded")}</pre>`).join("\n")}</html>`;
  return `# ${md(finding.title)}\n\n${Object.entries(sections).map(([key, value]) =>
    `## ${key}\n\n${md(value || "Unrecorded")}`).join("\n\n")}\n`;
}

export function bountyRouter({ token, directory }) {
  const router = express.Router();
  if (!token) {
    router.use((_req, res) => res.status(503).json({ error: "Set RANKR_BOUNTY_TOKEN to enable this workspace." }));
    return router;
  }
  if (token.length < 32) throw new Error("RANKR_BOUNTY_TOKEN must contain at least 32 characters.");
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const path = join(directory, "workspace.json");
  let state = { programs: [], findings: [], events: [], catalogs: [] };
  try { state = JSON.parse(readFileSync(path, "utf8")); } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  function save(key, item, action, details) {
    const current = state[key] || [];
    const exists = current.some(record => record.id === item.id);
    const next = {
      ...state,
      [key]: exists ? current.map(record => record.id === item.id ? item : record) : [...current, item],
      events: [...state.events, { action, id: item.id, at: new Date().toISOString(), details }],
    };
    persist(next);
  }

  function persist(next) {
    const data = JSON.stringify(next);
    if (Buffer.byteLength(data) > 16 * 1024 * 1024) invalid("Workspace storage limit reached.");
    const temp = join(directory, `workspace-${randomUUID()}.tmp`);
    writeFileSync(temp, data, { mode: 0o600, flag: "wx" });
    renameSync(temp, path);
    state = next;
  }

  const expected = digest(`Bearer ${token}`);
  router.use((req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (!timingSafeEqual(expected, digest(req.get("Authorization") || ""))) {
      return res.status(401).json({ error: "A valid workspace token is required." });
    }
    next();
  });
  router.use(express.json({ limit: "128kb" }));

  const programFor = id => {
    const program = state.programs.find(item => item.id === id);
    if (!program) invalid("Program not found.");
    return program;
  };
  const findingFor = id => {
    const finding = state.findings.find(item => item.id === id);
    if (!finding) invalid("Finding not found.");
    return finding;
  };
  const policyRevision = id => state.events.filter(event => event.id === id).length;
  const policy = finding => eligibility(finding, programFor(finding.programId),
    state.findings.some(other => other.id !== finding.id && other.fingerprint === finding.fingerprint &&
      (other.createdAt < finding.createdAt || (other.createdAt === finding.createdAt &&
        state.findings.indexOf(other) < state.findings.indexOf(finding)))));

  const marketplacePrograms = () => state.marketplace?.programs || [];
  const importPrograms = (input, source) => {
    const merged = mergeSnapshots(marketplacePrograms(), input, source === "Reviewed snapshot");
    const programs = merged.programs.map(item => {
      const old = marketplacePrograms().find(program => program.id === item.id);
      if (item.importSource) return item;
      if (old?.verifiedAt === item.verifiedAt && old.importSource === source) return old;
      return { ...item, importSource: source };
    });
    persist({ ...state, marketplace: {
      ...state.marketplace, programs,
      notices: [...(state.marketplace?.notices || []), ...merged.notices].slice(-250),
    } });
    return { imported: input.length, updates: merged.notices.length };
  };

  router.post("/marketplace/import", (req, res) => {
    res.json(importPrograms(req.body?.programs, "Reviewed snapshot"));
  });

  let discovering = false;
  let lastDiscovery = 0;
  router.post("/marketplace/sync", async (_req, res, next) => {
    const { RANKR_MARKETPLACE_FEED: feed, RANKR_H1_USER: username, RANKR_H1_TOKEN: secret } = process.env;
    if (!feed && !(username && secret)) return next(Object.assign(new Error("Configure a reviewed feed or HackerOne credentials."), { status: 400 }));
    if (discovering || Date.now() - lastDiscovery < 60000) return next(Object.assign(new Error("Wait one minute between sync attempts."), { status: 400 }));
    discovering = true;
    lastDiscovery = Date.now();
    try {
      const summary = {};
      if (feed) {
        const raw = readFileSync(feed, "utf8");
        if (Buffer.byteLength(raw) > 4 * 1024 * 1024) invalid("Reviewed feed exceeds 4 MiB.");
        summary.feed = importPrograms(JSON.parse(raw), "Reviewed snapshot");
      }
      if (username && secret) {
        const records = await discoverHackerOne(username, secret);
        const protectedIds = new Set(marketplacePrograms()
          .filter(item => item.importSource !== "HackerOne API").map(item => item.id));
        summary.hackerOne = importPrograms(records.filter(item => !protectedIds.has(snapshot(item).id)), "HackerOne API");
      }
      res.json(summary);
    } catch (error) {
      next(error.status ? error : Object.assign(new Error("Program sync failed. Check source configuration and availability."), { status: 502 }));
    } finally {
      discovering = false;
    }
  });

  router.post("/marketplace/:id/save", (req, res) => {
    if (!marketplacePrograms().some(item => item.id === req.params.id) || typeof req.body?.saved !== "boolean") {
      invalid("Invalid program bookmark.");
    }
    const saved = new Set(state.marketplace.saved || []);
    if (req.body.saved) saved.add(req.params.id);
    else saved.delete(req.params.id);
    persist({ ...state, marketplace: { ...state.marketplace, saved: [...saved] } });
    res.json({ saved: req.body.saved });
  });

  router.post("/marketplace/:id/review", (req, res) => {
    const item = marketplacePrograms().find(program => program.id === req.params.id);
    if (!item) invalid("Marketplace program not found.");
    const existing = state.programs.find(program => program.marketplaceId === item.id);
    if (existing) return res.json(existing);
    const program = {
      id: randomUUID(), marketplaceId: item.id, name: item.name, source: item.url, platform: item.platform,
      inScope: [], outOfScope: [], eligible: [], excluded: [], restrictions: item.restrictions,
      rateLimits: "", requirements: item.qualifications.join("\n"), disclosure: "", publishedBounty: "", reviewed: false,
    };
    save("programs", program, "Marketplace policy added for review");
    res.status(201).json(program);
  });

  router.get("/", (_req, res) => res.json({
    ...state, marketplace: {
      ...state.marketplace, sources,
      programs: marketplacePrograms().map(item => ({ ...item, stale: stale(item) })),
    }, catalogs: (state.catalogs || []).map(({ entries, ...catalog }) => ({ ...catalog, count: entries.length })),
    platforms, statuses, severities, reportStates,
    findings: state.findings.map(item => {
      const linked = marketplacePrograms().find(program => program.id === programFor(item.programId).marketplaceId);
      const eligibility = policy(item);
      return { ...item, eligibility, marketplaceReview: linked && reviewMarketplaceFinding(linked, item, eligibility) };
    }),
  }));

  let syncing = false;
  let lastAttempt = 0;
  router.post("/intel/sync", async (_req, res, next) => {
    if (syncing || Date.now() - lastAttempt < 60_000) {
      return res.status(429).json({ error: "Wait one minute between sync attempts." });
    }
    lastAttempt = Date.now();
    syncing = true;
    try {
      const catalog = await fetchKev().catch(() => {
        throw Object.assign(new Error("CISA KEV synchronization failed. The previous catalog is retained."), { status: 502 });
      });
      save("catalogs", catalog, `CISA KEV synchronized (${catalog.version})`);
      res.json({ version: catalog.version, count: catalog.entries.length });
    } catch (error) {
      next(error);
    } finally {
      syncing = false;
    }
  });

  router.get("/intel/:cve", (req, res) => {
    const cve = req.params.cve.toUpperCase();
    if (!cvePattern.test(cve)) invalid("Invalid CVE ID.");
    const catalog = state.catalogs?.[0];
    res.json({ cve, retrievedAt: catalog?.retrievedAt ?? null,
      entry: catalog?.entries.find(item => item.id === cve) ?? null });
  });

  router.post("/programs", (req, res) => {
    const input = req.body || {};
    if (input.id) programFor(input.id);
    const program = {
      id: input.id || randomUUID(),
      platform: choice(input.platform, platforms, "platform"),
      name: field(input.name, "program name", true),
      source: field(input.source, "policy reference", true),
      inScope: [...new Set(lines(input.inScope).map(assetOrigin))],
      outOfScope: [...new Set(lines(input.outOfScope).map(assetOrigin))],
      eligible: lines(input.eligible),
      excluded: lines(input.excluded),
      restrictions: field(input.restrictions, "testing restrictions"),
      rateLimits: field(input.rateLimits, "rate limits"),
      requirements: field(input.requirements, "requirements"),
      disclosure: field(input.disclosure, "disclosure policy"),
      publishedBounty: field(input.publishedBounty, "published bounty"),
      reviewed: input.reviewed === true,
      marketplaceId: input.id ? programFor(input.id).marketplaceId : undefined,
    };
      save("programs", program, input.id ? "Program policy updated" : "Program policy recorded",
      input.id ? programFor(input.id) : undefined);
    res.status(input.id ? 200 : 201).json(program);
  });

  router.post("/findings", (req, res) => {
    const input = req.body || {};
    const program = programFor(input.programId);
    const previous = input.id ? findingFor(input.id) : null;
    if (previous && !["Draft", "Approved"].includes(previous.reportState)) invalid("Submitted findings are read-only.");
    const asset = assetOrigin(input.asset);
    const fields = classifyFinding(input);
    const oldInventory = previous?.cve === fields.cve && previous?.asset === asset ? previous?.investigation?.inventory : null;
    const investigation = investigate(fields, oldInventory || {});
    if (fields.status === "Confirmed" && investigation.status === "Patched or mitigated") {
      invalid("The verified runtime lacks the advisory prerequisite. Revise the classification before confirming.");
    }
    const fingerprint = digest(JSON.stringify([program.id, asset, fields.category.toLowerCase(),
      fields.title.toLowerCase(), fields.cve])).toString("hex");
    const finding = { ...fields, investigation, asset, programId: program.id, id: previous?.id || randomUUID(),
      createdAt: previous?.createdAt || new Date().toISOString(), fingerprint, reportState: "Draft" };
    save("findings", finding, previous ? "Finding revised" : "Finding recorded");
    res.status(previous ? 200 : 201).json(finding);
  });

  router.post("/findings/:id/investigate", (req, res) => {
    const finding = findingFor(req.params.id);
    if (!["Draft", "Approved"].includes(finding.reportState)) invalid("Submitted findings are read-only.");
    const inventory = {
      product: field(req.body?.product, "software product"),
      version: field(req.body?.version, "software version"),
      provenance: field(req.body?.provenance, "inventory provenance"),
      confidence: choice(req.body?.confidence, ["Unknown", "Header or public marker", "Verified runtime inventory"], "version confidence"),
    };
    if (inventory.confidence === "Verified runtime inventory" &&
        (!inventory.provenance || !inventory.product || !inventory.version)) {
      invalid("Verified inventory requires a product, version and provenance.");
    }
    const investigation = investigate(finding, inventory);
    const revised = { ...finding, investigation, reportState: "Draft" };
    if (investigation.status === "Patched or mitigated" && finding.status === "Confirmed") {
      revised.status = "Not applicable";
      revised.investigation = investigate(revised, inventory);
    }
    delete revised.approvedPolicy;
    save("findings", revised, "Applicability reviewed");
    res.json(revised);
  });

  router.post("/findings/:id/status", (req, res) => {
    const finding = findingFor(req.params.id);
    const next = choice(req.body?.status, reportStates, "report state");
    const transitions = { Draft: ["Approved"], Approved: ["Submitted"], Submitted: ["Accepted", "Rejected", "Duplicate"] };
    if (!transitions[finding.reportState]?.includes(next)) invalid("Invalid report transition.");
    const program = programFor(finding.programId);
    const linked = marketplacePrograms().find(item => item.id === program.marketplaceId);
    if (linked && ["Approved", "Submitted"].includes(next) &&
        reviewMarketplaceFinding(linked, finding, policy(finding)) !== "Potentially eligible finding") {
      invalid("Review current published scope and resolve marketplace eligibility before advancing the report.");
    }
    if (next === "Submitted" && finding.approvedPolicy !== policyRevision(program.id)) {
      invalid("The program policy changed after approval. Revise and approve the finding again.");
    }
    if (["Approved", "Submitted"].includes(next) && policy(finding) !== "Ready for manual report review") {
      invalid("Resolve the evidence and eligibility flags before recording approval or submission.");
    }
    const updated = { ...finding, reportState: next };
    if (next === "Approved") {
      updated.approvedPolicy = policyRevision(program.id);
      updated.approvedMarketplace = linked?.revision;
    }
    if (next === "Submitted" && linked && finding.approvedMarketplace !== linked.revision) {
      invalid("The marketplace policy changed after approval. Revise and approve the finding again.");
    }
    save("findings", updated, `Report marked ${next.toLowerCase()}`);
    res.json(updated);
  });

  router.post("/findings/:id/:ledger(award|payment)", (req, res) => {
    const finding = findingFor(req.params.id);
    const amount = field(req.body?.amount, "payment amount", true);
    const currency = field(req.body?.currency, "payment currency", true).toUpperCase();
    const reference = field(req.body?.reference, "payment reference", true);
    if (finding.reportState !== "Accepted" || !/^\d{1,12}(?:\.\d{1,4})?$/.test(amount) ||
        Number(amount) <= 0 || !/^[A-Z]{3}$/.test(currency)) invalid("Record a positive payment on an accepted report.");
    const key = req.params.ledger;
    const date = req.body.date || new Date().toISOString().slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date)) ||
        new Date(date).toISOString().slice(0, 10) !== date || Date.parse(date) > Date.now()) invalid("Enter a valid transaction date.");
    const entry = { amount, currency, reference, date, recordedAt: new Date().toISOString() };
    save("findings", { ...finding, [key]: entry }, key === "award" ? "Confirmed award recorded" : "Actual payment recorded", finding[key]);
    res.json(entry);
  });

  router.get("/findings/:id/report/:format", (req, res) => {
    const finding = findingFor(req.params.id);
    const format = choice(req.params.format, ["md", "html", "json"], "report format");
    res.set("X-Content-Type-Options", "nosniff");
    res.attachment(`rankr-report.${format}`).send(report(finding, programFor(finding.programId), format));
  });

  router.use((error, _req, res, _next) => {
    const status = [400, 413, 502].includes(error.status) ? error.status : 500;
    res.status(status).json({ error: status === 500 ? "Workspace operation failed." : error.message });
  });
  return router;
}
