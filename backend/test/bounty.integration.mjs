import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import express from "express";
import { assetOrigin, bountyRouter, classifyFinding, scopeStatus } from "../src/bounty.js";
import { matchCVEs } from "../src/cves.js";

test("scope normalization requires exact reviewed origins and gives exclusions priority", () => {
  const origin = assetOrigin("https://EXAMPLE.test:443/");
  assert.equal(origin, "https://example.test");
  const program = { reviewed: true, inScope: [origin], outOfScope: [origin] };
  assert.equal(scopeStatus(program, origin), "Out of scope");
  assert.equal(scopeStatus(program, "https://sub.example.test"), "Manual scope review required");
  assert.equal(scopeStatus({ ...program, outOfScope: [], reviewed: false }, origin), "Manual scope review required");
  for (const value of ["file:///etc", "https://*.test", "https://u:p@example.test", "https://example.test/path"]) {
    assert.throws(() => assetOrigin(value));
  }
});

test("observations and version matches cannot support a confirmed label", () => {
  for (const evidenceType of ["Observation", "Version match", "Manual verification"]) {
    assert.throws(() => classifyFinding({ title: "Missing CSP", category: "XSS", status: "Confirmed",
      severity: "High", evidenceType, evidence: "CSP header absent" }), /Confirmation requires/);
  }
  const matches = matchCVEs({ cms: "wordpress", cmsVersion: "5.0", wpSignals: { usersOpen: true } });
  assert.ok(matches.cves.length);
  assert.ok(matches.cves.every(item => item.exploitable === null));
});

test("workspace separates auth, approval, duplicates, downloaded evidence and actual payments", async t => {
  const directory = await mkdtemp(join(tmpdir(), "rankr-bounty-"));
  const token = "a".repeat(48);
  const app = express();
  app.use("/api/bounty", bountyRouter({ token, directory }));
  const server = await new Promise(resolve => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
  t.after(async () => {
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await rm(directory, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${server.address().port}/api/bounty`;
  const send = (path, body) => fetch(base + path, {
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
  });
  assert.equal((await fetch(base)).status, 401);
  const rules = { platform: "Independent", name: "Fixture program", source: "Synthetic written policy",
    reviewed: true, inScope: "https://example.test" };
  const program = await (await send("/programs", rules)).json();
  const fields = { programId: program.id, asset: "https://example.test", title: "Fixture <script> tag", category: "Fixture",
    status: "Confirmed", severity: "Low", evidenceType: "Manual verification", source: "Local synthetic record",
    evidence: "<img src=x onerror=alert(1)>", impact: "Synthetic observed impact", reviewReason: "Manual fixture review" };
  const created = await send("/findings", fields);
  assert.equal(created.status, 201);
  const item = await created.json();
  const statusPath = `/findings/${item.id}/status`;
  assert.equal((await send(statusPath, { status: "Submitted" })).status, 400);
  assert.equal((await send(statusPath, { status: "Approved" })).status, 200);
  assert.equal((await send("/programs", { ...rules, id: program.id, requirements: "Re-review reports" })).status, 200);
  assert.equal((await send(statusPath, { status: "Submitted" })).status, 400);
  assert.equal((await send("/findings", { ...fields, id: item.id })).status, 200);
  assert.equal((await send(statusPath, { status: "Approved" })).status, 200);
  assert.equal((await send(statusPath, { status: "Submitted" })).status, 200);
  assert.equal((await send(statusPath, { status: "Accepted" })).status, 200);
  assert.equal((await send(`/findings/${item.id}/payment`, { amount: "10.50", currency: "USD", reference: "fixture" })).status, 200);
  const exported = await send(`/findings/${item.id}/report/html`);
  assert.match(exported.headers.get("Content-Disposition"), /attachment/);
  const html = await exported.text();
  assert.doesNotMatch(html, /<script>|<img /);
  assert.match(html, /&lt;img /);
  const second = await (await send("/findings", fields)).json();
  const data = await (await send("")).json();
  assert.equal(data.findings.find(finding => finding.id === second.id).eligibility, "Previously identified within Rankr");
  assert.equal(data.findings.find(finding => finding.id === item.id).payment.amount, "10.50");
  assert.equal(data.events.find(event => event.action === "Program policy updated").details.name, rules.name);
  const php = await (await send("/findings", { ...fields, title: "Historical PHP CVE", cve: "CVE-2007-3205" })).json();
  const review = await send(`/findings/${php.id}/investigate`, {
    product: "PHP", version: "8.5.13", provenance: "Fixture package inventory",
    confidence: "Verified runtime inventory",
  });
  assert.equal(review.status, 200);
  const reviewed = await review.json();
  assert.equal(reviewed.status, "Not applicable");
  assert.equal(reviewed.investigation.targetVerification, "Unverified");
  assert.equal((await send("/findings", { ...fields, id: php.id, cve: "CVE-2007-3205" })).status, 400);
  assert.equal((await send(`/findings/${php.id}/status`, { status: "Approved" })).status, 400);
  const validation = await (await send(`/findings/${php.id}/report/json`)).json();
  assert.equal(validation.sections.Investigation, "Patched or mitigated");

});
