import assert from "node:assert/strict";
import { test } from "node:test";
import { addressesFromHtml, auditVerified, candidateKey, milesBetween, scopeFor, scopedEmail, verifyLocation } from "../src/geography.js";

const scope = scopeFor({ city: "Charleston", state: "SC" });
const local = { street: "80 Broad St", city: "Charleston", state: "SC", zip: "29401", source: "https://example.com/contact" };
const result = { city: "CHARLESTON", place: "Charleston", state: "SC", zip: "29401", latitude: 32.7765, longitude: -79.9311 };
const lookup = async () => [result];

test("state, postal city, and incorporated place are checked independently", async () => {
  assert.equal((await verifyLocation([local], scope, lookup)).status, "Verified match");
  for (const address of [{ ...local, state: "WV" }, { ...local, city: "Elgin", state: "IL" }]) {
    assert.equal((await verifyLocation([address], scope, lookup)).status, "Outside search area");
  }
  const suburb = async () => [{ ...result, place: "North Charleston" }];
  assert.equal((await verifyLocation([local], scope, suburb)).status, "Outside search area");
});

test("multiple offices can include a verified local branch while contradictory matches are withheld", async () => {
  assert.equal((await verifyLocation([{ ...local, city: "Elgin", state: "IL" }, local], scope, lookup)).status, "Verified match");
  assert.equal((await verifyLocation([{ ...local, zip: "60120" }], scope, lookup)).status, "Conflicting location");
  assert.equal((await verifyLocation([local], scope, async () => [{ ...result, city: "ELGIN" }])).status, "Conflicting location");
  assert.equal((await verifyLocation([], scope, lookup)).status, "Unverified location");
});

test("search scope participates in deduplication, and unrelated email domains are omitted", () => {
  const url = "https://example.com/";
  assert.notEqual(candidateKey(url, scope), candidateKey(url, scopeFor({ city: "Charleston", state: "WV" })));
  assert.equal(scopedEmail("office@forms.example.com", url), "office@forms.example.com");
  assert.equal(scopedEmail("office@notexample.com", url), "");
  assert.equal(scopedEmail("office@unrelated.test", url), "");
});

test("radius boundaries are evaluated in miles and rejected candidates never enter the auditor", async () => {
  const center = { latitude: 32.7, longitude: -79.9 };
  const distance = milesBetween(center, result);
  for (const [offset, expected] of [[0, "Verified match"], [-0.00001, "Outside search area"]]) {
    const radius = { ...scope, mode: "radius", center, radius: distance + offset };
    const audited = await auditVerified({ url: "https://example.com" }, () => verifyLocation([local], radius, lookup),
      async () => ({ verdict: "Prime lead" }));
    assert.equal(audited.location.status, expected);
    assert.equal(Boolean(audited.audit), expected === "Verified match");
  }
});

test("website address evidence is read from structured metadata, not a marketing phrase", () => {
  const schema = { "@type": "Dentist", address: { streetAddress: local.street, addressLocality: local.city,
    addressRegion: local.state, postalCode: local.zip } };
  assert.deepEqual(addressesFromHtml(`<script type="application/ld+json">${JSON.stringify(schema)}</script>`, local.source), [local]);
  assert.deepEqual(addressesFromHtml("<p>Serving Charleston, SC</p>", local.source), []);
});
