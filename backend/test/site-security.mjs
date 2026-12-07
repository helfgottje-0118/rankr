import assert from "node:assert/strict";
import { test } from "node:test";
import { siteSecurity } from "../src/site-security.js";

function banner(value) {
  return { "x-powered-by": value };
}

test("WordPress and PHP versions are independent", () => {
  const visible = siteSecurity({ cms: "wordpress", cmsVersion: "6.9", headers: banner("PHP/8.3.7"), year: 2026 });
  assert.equal(visible.wordpress, "Yes");
  assert.equal(visible.php, "Confirmed");
  assert.equal(visible.version, "8.3.7");
  assert.equal(visible.support, "Security fixes only");
  assert.equal(visible.advisories[0].cve, "CVE-2024-4577");
  assert.match(visible.advisories[0].applicability, /^Potential/);
  const hidden = siteSecurity({ cms: "wordpress", cmsVersion: "6.9" });
  assert.equal(hidden.php, "Likely");
  assert.equal(hidden.version, "");
  assert.equal(hidden.advisories.length, 0);
});

test("absent evidence distinguishes checked and unavailable pages", () => {
  assert.equal(siteSecurity({ cms: "wix", observed: true }).php, "Not Detected");
  assert.equal(siteSecurity({ observed: false }).php, "Unknown");
});

test("conflicting banners withhold the version and advisory match", () => {
  const result = siteSecurity({ cms: "wix", conflict: true, headers: banner("PHP/8.3.7, PHP/8.3.8") });
  assert.equal(result.wordpress, "Unknown");
  assert.equal(result.version, "");
  assert.equal(result.versionConfidence, "Conflicting banners");
  assert.equal(result.advisories.length, 0);
});

test("fixed, partial, prerelease, and unrelated PHP banners avoid an incorrect CVE match", () => {
  for (const value of ["PHP/8.3.8", "PHP/8.3", "PHP/8.3.7-dev", "PHP/8.0.30", "PHP/8.4.1"]) {
    assert.equal(siteSecurity({ headers: banner(value) }).advisories.length, 0, value);
  }
});
