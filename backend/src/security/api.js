// Express router exposing the security research engine over HTTP.
// Mounted at /api/security by src/index.js.
import express from "express";

export function securityRouter() {
  const router = express.Router();
  const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); res.status(500).json({ error: e.message }); });

  router.get("/health", (req, res) => res.json({ ok: true, engine: "rankr-security", model: "RVPS-1" }));

  router.get("/tools", wrap(async (req, res) => {
    const { toolInventory } = await import("./sast/tools.js");
    const { aiAvailable } = await import("./ai/index.js");
    res.json({ tools: toolInventory(), ai: await aiAvailable() });
  }));

  router.post("/scan", wrap(async (req, res) => {
    const { path: target, tools, codeql } = req.body || {};
    if (!target) return res.status(400).json({ error: "a 'path' is required" });
    const { scanProject } = await import("./sast/engine.js");
    const { scan, findings } = await scanProject(target, { tools, codeql });
    res.json({ scan, findings });
  }));

  router.post("/dependencies", wrap(async (req, res) => {
    const { path: target } = req.body || {};
    if (!target) return res.status(400).json({ error: "a 'path' is required" });
    const { scanDependencies } = await import("./sast/deps.js");
    res.json(await scanDependencies(target));
  }));

  router.post("/cve/search", wrap(async (req, res) => {
    const { searchVulns } = await import("./intel/index.js");
    res.json(await searchVulns(req.body || {}));
  }));

  router.get("/cve/:id", wrap(async (req, res) => {
    const { lookupCve } = await import("./intel/index.js");
    res.json(await lookupCve(req.params.id));
  }));

  router.post("/wordpress/analyze", wrap(async (req, res) => {
    const { path: target, slug, type = "plugin", version, offline } = req.body || {};
    const { fetchComponent, analyzeComponent } = await import("./wordpress/index.js");
    let dir = target, v = version;
    if (!dir && slug) { const f = await fetchComponent(type, slug, version); dir = f.dir; v = f.version; }
    if (!dir) return res.status(400).json({ error: "provide 'path' or 'slug'" });
    res.json(await analyzeComponent(dir, { version: v, offline }));
  }));

  router.post("/wordpress/diff", wrap(async (req, res) => {
    const { type = "plugin", slug, vulnVersion, patchedVersion, offline } = req.body || {};
    if (!slug || !vulnVersion || !patchedVersion) return res.status(400).json({ error: "slug, vulnVersion and patchedVersion are required" });
    const { diffReleases } = await import("./wordpress/diff.js");
    res.json(await diffReleases(type, slug, vulnVersion, patchedVersion, { offline }));
  }));

  router.get("/lab/status", wrap(async (req, res) => {
    const { labStatus } = await import("./lab/index.js");
    res.json(await labStatus());
  }));
  router.post("/lab/:action", wrap(async (req, res) => {
    const lab = await import("./lab/index.js");
    const a = req.params.action;
    if (a === "start") return res.json(await lab.labStart(req.body || {}));
    if (a === "stop") return res.json(await lab.labStop(req.body || {}));
    if (a === "install-plugin") { const { slug, version } = req.body || {}; return res.json(await lab.installPluginVersion(slug, version)); }
    res.status(400).json({ error: "action must be start|stop|install-plugin" });
  }));

  router.post("/verify/:id", wrap(async (req, res) => {
    const { verifyFinding } = await import("./lab/verify.js");
    res.json(await verifyFinding(req.params.id, req.body || {}));
  }));

  router.get("/findings", wrap(async (req, res) => {
    const { listFindings } = await import("./store.js");
    let f = listFindings().filter((x) => x.status !== "deleted");
    const q = req.query;
    if (q.severity) f = f.filter((x) => x.severity === q.severity);
    if (q.category) f = f.filter((x) => x.category === q.category);
    if (q.verified) f = f.filter((x) => x.verification?.status === "verified");
    if (q.new) f = f.filter((x) => x.kind !== "known-cve");
    if (q.eligible) f = f.filter((x) => x.bounty?.eligible);
    f.sort((a, b) => (b.score?.score || 0) - (a.score?.score || 0));
    res.json({ count: f.length, findings: f.slice(0, Number(q.limit) || 200) });
  }));

  router.get("/findings/:id", wrap(async (req, res) => {
    const { getFinding } = await import("./store.js");
    const f = getFinding(req.params.id);
    if (!f) return res.status(404).json({ error: "not found" });
    res.json(f);
  }));

  router.get("/report/:id", wrap(async (req, res) => {
    const { getFinding } = await import("./store.js");
    const { render } = await import("./report/index.js");
    const f = getFinding(req.params.id);
    if (!f) return res.status(404).json({ error: "not found" });
    const fmt = (req.query.format || "json").toString();
    const text = render(f, fmt === "markdown" ? "md" : fmt, { program: f.bounty?.eligible ? f.bounty.program : undefined });
    const ct = { json: "application/json", sarif: "application/json", html: "text/html", md: "text/markdown" }[fmt] || "text/plain";
    res.type(ct).send(text);
  }));

  router.post("/ai/triage/:id", wrap(async (req, res) => {
    const { getFinding, updateFinding } = await import("./store.js");
    const { triageFinding, applyTriage } = await import("./ai/index.js");
    const f = getFinding(req.params.id);
    if (!f) return res.status(404).json({ error: "not found" });
    const t = await triageFinding(f, { root: f.target?.root });
    applyTriage(f, t);
    updateFinding(req.params.id, { ai: f.ai, confidence: f.confidence, aiFlag: f.aiFlag });
    res.json({ triage: t, finding: f });
  }));

  // bug bounty workspace
  router.get("/scope", wrap(async (req, res) => { const { listPrograms } = await import("./bounty/programs.js"); res.json(listPrograms()); }));
  router.post("/scope/import", wrap(async (req, res) => {
    const { importProgram } = await import("./bounty/programs.js");
    res.json(importProgram(req.body.program || req.body, { confirmAuthorization: !!req.body.authorize }));
  }));
  router.post("/scope/authorize/:id", wrap(async (req, res) => { const { confirmAuthorization } = await import("./bounty/programs.js"); res.json(confirmAuthorization(req.params.id)); }));
  router.post("/scope/check", wrap(async (req, res) => { const { scopeFor } = await import("./bounty/programs.js"); res.json(scopeFor(req.body.target, { vulnClass: req.body.class, action: req.body.active ? "active" : "passive" })); }));
  router.post("/submission/:id", wrap(async (req, res) => {
    const { updateFinding, audit } = await import("./store.js");
    const f = updateFinding(req.params.id, { submission: { status: req.body.status, program: req.body.program, reference: req.body.reference, updatedAt: new Date().toISOString() } });
    if (!f) return res.status(404).json({ error: "not found" });
    audit("submission.update", { finding: req.params.id, status: req.body.status });
    res.json(f);
  }));

  router.get("/dashboard", wrap(async (req, res) => { const { dashboard } = await import("./dashboard.js"); res.json(dashboard()); }));

  return router;
}
