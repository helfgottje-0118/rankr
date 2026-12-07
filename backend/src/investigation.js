export const phpRule = {
  cve: "CVE-2007-3205",
  references: [
    "https://www.cve.org/CVERecord?id=CVE-2007-3205",
    "https://nvd.nist.gov/vuln/detail/CVE-2007-3205",
    "https://www.php.net/manual/en/function.parse-str.php",
    "https://www.php.net/manual/en/migration80.incompatible.php",
  ],
  prerequisite: "Application code must depend on PHP's legacy parse_str behavior with an omitted result argument.",
  vendorFinding: "PHP deprecated the omitted result argument in 7.2 and made it mandatory in 8.0.",
};

export function investigate(finding, inventory = {}) {
  const { product = "", version = "", provenance = "", confidence = "Unknown" } = inventory;
  const rule = finding.cve === phpRule.cve ? phpRule : null;
  const references = rule?.references || (/^CVE-\d{4}-\d{4,}$/.test(finding.cve || "") ? [
    `https://www.cve.org/CVERecord?id=${finding.cve}`,
    `https://nvd.nist.gov/vuln/detail/${finding.cve}`,
  ] : []);
  const upstreamPhp = product.trim().toLowerCase() === "php";
  const major = /^(\d+)\.\d+\.\d+$/.exec(version)?.[1];
  const verified = confidence === "Verified runtime inventory" && Boolean(provenance);
  const removed = Boolean(rule && upstreamPhp && major && Number(major) >= 8);
  const evidenceMissing = [];
  if (!verified) evidenceMissing.push("Verified product, runtime version, and inventory provenance.");
  if (!rule) evidenceMissing.push("Review authoritative advisory, affected builds, backports, and configuration prerequisites.");
  if (rule && !removed) evidenceMissing.push("Review affected build, vendor patches, and application-specific prerequisite evidence.");
  return {
    inventory: { product, version, provenance, confidence },
    advisoryApplicability: removed ? (verified ? "Prerequisite absent" : "Prerequisite absent if reported version is accurate") : "Undetermined",
    configurationApplicability: removed && verified ? "Required runtime behavior removed" : "Undetermined",
    evidenceMissing,
    analysis: rule?.vendorFinding || "Manual advisory and prerequisite review required for this category.",
    prerequisites: rule ? [rule.prerequisite] : [],
    references,
    lab: rule ? "PHP 8 secure negative control available" : "No registered laboratory fixture",
    targetVerification: finding.status === "Confirmed" ? "Manual target verification recorded" : "Unverified",
    demonstratedImpact: finding.status === "Confirmed" ? finding.impact : "",
    status: removed && verified ? "Patched or mitigated" : evidenceMissing.length ? "Insufficient evidence" : "Manual review required",
  };
}
