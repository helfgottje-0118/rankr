import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import express from "express";
import { bountyRouter } from "../src/bounty.js";
import { discoverHackerOne, mergeSnapshots, reviewMarketplaceFinding, snapshot, stale } from "../src/marketplace.js";
import { bands, categories, overlaps } from "../../frontend/src/components/rewards.mjs";

const fixture = {
  platform: "Independent", company: "Test company", name: "Test policy", url: "https://example.test/security",
  status: "Open", verifiedAt: new Date(Date.now() - 10000).toISOString(), rewardKind: "paid",
  rewards: [{ currency: "USD", label: "Critical", min: 10000, max: 50000 }],
  authorizedAssets: ["https://example.test"], categories: ["Fixture"],
};

test("all paid band boundaries and an exact filter use integer hundredths", () => {
  for (const [name, min, max] of bands) {
    for (const amount of [min, Number.isFinite(max) ? max : min + 1]) {
      assert.deepEqual(categories({ rewards: [{ currency: "USD", min: amount, max: amount }] }), [name]);
    }
  }
  assert.deepEqual(categories(fixture), ["Starter", "Bronze", "Silver"]);
  assert.equal(overlaps({ min: null, max: 50000 }, 10000, 10000), false);
  assert.equal(overlaps({ min: 10000, max: 50000 }, 10000, 10000), true);
});

test("distinguishes explicit nonpayment, absent reward, and non-USD amounts", () => {
  assert.deepEqual(categories(snapshot({ ...fixture, rewardKind: "unpaid", rewards: [] })), ["Unpaid disclosure"]);
  assert.deepEqual(categories(snapshot({ ...fixture, rewards: [] })), ["Reward unknown"]);
  const euro = snapshot({ ...fixture, rewards: [{ ...fixture.rewards[0], currency: "EUR" }] });
  assert.equal(euro.rewards[0].currency, "EUR");
  assert.deepEqual(categories(euro), ["Reward unknown"]);
  assert.throws(() => snapshot({ ...fixture, rewards: [{ ...fixture.rewards[0], currency: "ZZZ" }] }), /Invalid reward tier/);
});

test("duplicates collapse, older imports cannot replace current policy, and conflicts reject the batch", () => {
  const alternate = { ...fixture, url: fixture.url + "/#rules" };
  const initial = mergeSnapshots([], [fixture, alternate]);
  assert.equal(initial.programs.length, 1);
  assert.equal(initial.notices.length, 1);
  assert.throws(() => mergeSnapshots(initial.programs, [{ ...fixture, status: "Closed" }]), /Conflicting snapshots/);
  assert.throws(() => snapshot({ ...fixture, rewards: [fixture.rewards[0], { ...fixture.rewards[0], max: 60000 }] }), /Conflicting amounts/);
  assert.equal(mergeSnapshots(initial.programs, [{ ...fixture, verifiedAt: "2020-01-01", status: "Closed" }]).programs[0].status, "Open");
  const updated = mergeSnapshots(initial.programs, [{ ...fixture, verifiedAt: new Date().toISOString(), status: "Closed" }]);
  assert.deepEqual(updated.notices[0].changes, ["Program status changed"]);
});

test("marketplace reviews fail closed on outdated policy, ambiguous exclusions, and unverified findings", () => {
  const finding = { asset: "https://example.test", category: "Fixture" };
  const program = snapshot(fixture);
  assert.equal(stale(program, Date.parse(program.verifiedAt) + 30 * 86400000), true);
  assert.equal(reviewMarketplaceFinding({ ...program, verifiedAt: "2020-01-01" }, finding), "Current program policy required");
  assert.equal(reviewMarketplaceFinding({ ...program, excludedAssets: [finding.asset] }, finding), "Excluded by published scope");
  assert.equal(reviewMarketplaceFinding({ ...program, excludedAssets: ["https://example.test/private"] }, finding), "Published exclusions require manual review");
  assert.equal(reviewMarketplaceFinding(program, finding, "Insufficiently supported"), "Insufficiently supported");
  assert.equal(reviewMarketplaceFinding(program, finding, "Ready for manual report review"), "Potentially eligible finding");
});

test("HackerOne discovery follows only fixed API pagination and drops private entries", async () => {
  const requests = [];
  const list = await discoverHackerOne("fixture-user", "fixture-token", async (url, options) => {
    requests.push(url);
    assert.equal(url.origin, "https://api.hackerone.com");
    assert.equal(options.redirect, "error");
    return new Response(JSON.stringify(requests.length === 1
      ? { links: { next: "https://example.test/untrusted" }, data: [
        { attributes: { state: "public_mode", handle: "fixture", name: "Fixture", offers_bounties: true } },
        { attributes: { state: "private_mode", handle: "private", name: "Private" } },
      ] }
      : { data: [] }));
  });
  assert.equal(requests.length, 2);
  assert.equal(list.length, 1);
  assert.deepEqual(snapshot(list[0]).rewards, []);
});

test("workspace stores imports and bookmarks, links a review without granting scope, and gates submission", async t => {
  const directory = await mkdtemp(join(tmpdir(), "rankr-marketplace-"));
  const token = "marketplace-test-token".repeat(2);
  const app = express().use(bountyRouter({ token, directory }));
  const server = app.listen(0, "127.0.0.1");
  await new Promise(resolve => server.once("listening", resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const send = (path, body) => fetch(base + path, {
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
  });
  assert.equal((await fetch(base + "/marketplace/import", { method: "POST" })).status, 401);
  assert.equal((await send("/marketplace/import", { programs: [fixture] })).status, 200);
  const id = snapshot(fixture).id;
  const link = await (await send(`/marketplace/${id}/review`, {})).json();
  assert.equal(link.reviewed, false);
  assert.deepEqual(link.inScope, []);
  assert.equal((await send(`/marketplace/${id}/save`, { saved: true })).status, 200);
  let data = await (await send("/")).json();
  assert.deepEqual(data.marketplace.saved, [id]);
  const create = await send("/findings", {
    title: "Fixture evidence", category: "Fixture", programId: link.id, asset: fixture.authorizedAssets[0],
    status: "Confirmed", severity: "Low", evidenceType: "Manual verification",
    source: "Fixture evidence", evidence: "Fixture evidence", impact: "Fixture impact", reviewReason: "Fixture review",
  });
  assert.equal(create.status, 201);
  const finding = await create.json();
  const path = `/findings/${finding.id}/status`;
  assert.equal((await send(path, { status: "Approved" })).status, 400);
  assert.equal((await send("/programs", { ...link, inScope: fixture.authorizedAssets[0], outOfScope: "", eligible: "Fixture", excluded: "", reviewed: true })).status, 200);
  assert.equal((await send(path, { status: "Approved" })).status, 200);
  assert.equal((await send("/marketplace/import", { programs: [{ ...fixture, verifiedAt: new Date().toISOString(), excludedAssets: fixture.authorizedAssets }] })).status, 200);
  assert.equal((await send(path, { status: "Submitted" })).status, 400);
  data = await (await send("/")).json();
  assert.equal(data.findings[0].marketplaceReview, "Excluded by published scope");
  assert.equal(data.findings[0].payment, undefined);
});
