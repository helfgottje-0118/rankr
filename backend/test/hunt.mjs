import assert from "node:assert/strict";
import { test } from "node:test";
import { browserAuditFailure } from "../src/audit.js";
import { classifyReachability, inspectBusiness, scopeFor, verifyLocation } from "../src/geography.js";
import { discoverLeads } from "../src/hunt.js";

const scope = scopeFor({ city: "Charleston", state: "South Carolina" });
const job = { query: "Dentist in Charleston", variant: "dentist Charleston SC", what: "Dentist", scope };
const office = { street: "80 Broad St", city: "Charleston", state: "SC", zip: "29401", source: "https://local.example/contact" };
const match = { city: "Charleston", place: "Charleston", state: "SC", zip: "29401", latitude: 32.77, longitude: -79.93 };
const verify = (addresses, requested) => verifyLocation(addresses, requested, async () => [match]);

test("contact-page evidence works when a homepage contains no address", async () => {
  const output = await inspectBusiness("https://local.example/", async url => {
    const html = url.pathname === "/"
      ? '<title>Dental office</title><a href="/contact-us">Contact</a>'
      : "<address>80 Broad St<br>Charleston, South Carolina 29401</address>";
    return { url, statusCode: 200, html };
  });
  assert.ok(output.addresses.some(address => address.state === "SC" && address.city === "Charleston"));
  assert.equal((await verify(output.addresses, scope)).status, "Verified match");
});

test("provider failure, duplicate hits, invalid input, audit failures and pending work reconcile", async () => {
  const urls = ["https://local.example/", "https://local.example/about", "https://second.example/",
    "https://elgin.example/", "https://unknown.example/", "https://pending.example/", "file:///tmp/x"];
  const status = classifyReachability({ statusCode: 200 });
  const phases = [];
  const output = await discoverLeads([job, { ...job, variant: "provider failure" }], {
    count: 4,
    search: async variant => {
      if (variant === "provider failure") throw Object.assign(new Error("Rate limited"), { code: "HTTP 429" });
      return { results: urls.map(url => ({ url, title: "Dental office" })) };
    },
    inspect: async url => ({
      addresses: url.includes("unknown") ? [] : url.includes("elgin") ? [{ ...office, city: "Elgin", state: "IL" }] : [office],
      reachability: status, pages: [{ url, html: "<title>Dental office</title>" }],
    }),
    verify,
    audit: async (_, url) => {
      assert.doesNotMatch(url, /elgin|unknown/);
      if (url.includes("second")) throw new Error("Browser unavailable");
      return { state: "Partial", title: "Dental office", reachability: status, score: 50, findings: [] };
    },
    progress: value => phases.push(value.phase),
  });
  assert.deepEqual(output.categories, {
    discovered: 7, duplicate: 1, invalid: 1, pending: 1, processed: 4, outside: 1, conflicting: 0, unverified: 1,
    verified: 2, reachable: 4, unreachable: 0, completed: 0, partial: 1, failed: 1, scored: 1,
  });
  assert.equal(output.diagnostics.length, output.categories.discovered);
  assert.deepEqual(output.leads.map(lead => lead.auditStatus), ["Partial", "Failed"]);
  assert.ok(output.leads.every(lead => lead.location.status === "Verified match" && !lead.recommended));
  assert.equal(output.needsVerification.length, 1);
  assert.deepEqual(output.providers[0].errors, ["HTTP 429"]);
  assert.deepEqual(new Set(phases), new Set(["Discovery", "Geographic verification", "Website checks"]));
});

test("an HTTP response confirms connectivity even when the page cannot be assessed", () => {
  for (const statusCode of [403, 404, 429, 500]) {
    assert.equal(classifyReachability({ statusCode }).reachable, true);
    assert.equal(browserAuditFailure({ statusCode }).reachable, true);
  }
  assert.equal(classifyReachability({ error: { code: "ENOTFOUND" } }).status, "DNS failure");
  assert.equal(classifyReachability({ error: { code: "CERT_HAS_EXPIRED" } }).status, "TLS failure");
  assert.equal(classifyReachability({ error: { code: "REDIRECT" } }).status, "Redirect failure");
  assert.equal(browserAuditFailure(new Error("browserType.launch: permission denied")).status, "Browser rendering failure");
  assert.equal(browserAuditFailure(new Error("browserType.launch: permission denied")).reachable, null);
});
