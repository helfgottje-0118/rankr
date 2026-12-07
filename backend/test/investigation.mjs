import assert from "node:assert/strict";
import { test } from "node:test";
import { investigate } from "../src/investigation.js";

const finding = { cve: "CVE-2007-3205", status: "Potential" };
const runtime = {
  product: "PHP", version: "8.5.13", provenance: "Synthetic package inventory",
  confidence: "Verified runtime inventory",
};

test("verified PHP 8.5.13 lacks the historical CVE prerequisite", () => {
  const result = investigate(finding, runtime);
  assert.equal(result.status, "Patched or mitigated");
  assert.equal(result.advisoryApplicability, "Prerequisite absent");
  assert.equal(result.targetVerification, "Unverified");
  assert.equal(result.demonstratedImpact, "");
});

test("a header or missing provenance cannot verify the runtime", () => {
  for (const inventory of [
    { ...runtime, confidence: "Header or public marker", provenance: "X-Powered-By" },
    { ...runtime, provenance: "" },
  ]) {
    const result = investigate(finding, inventory);
    assert.equal(result.status, "Insufficient evidence");
    assert.equal(result.advisoryApplicability, "Prerequisite absent if reported version is accurate");
  }
});

test("legacy and ambiguous versions, vendor builds, and unsupported findings require review", () => {
  for (const inventory of [
    { ...runtime, version: "7.4.33" },
    { ...runtime, version: "8.5.13-vendor1" },
    { ...runtime, product: "WordPress" },
  ]) assert.equal(investigate(finding, inventory).advisoryApplicability, "Undetermined");

  const unsupported = investigate({ category: "SQL injection", status: "Potential" }, runtime);
  assert.equal(unsupported.lab, "No registered laboratory fixture");
  assert.equal(unsupported.targetVerification, "Unverified");
});
