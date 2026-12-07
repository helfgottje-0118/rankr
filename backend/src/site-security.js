const supportYears = { "8.2": [2024, 2026], "8.3": [2025, 2027], "8.4": [2026, 2028], "8.5": [2027, 2029], "8.6": [2028, 2030] };
const references = ["https://www.php.net/supported-versions.php", "https://www.php.net/ChangeLog-8.php"];

export function generatorFromHtml(html) {
  for (const tag of html.slice(0, 4000).match(/<meta\s[^>]*>/gi) || []) {
    if (/\bname\s*=\s*["']generator["']/i.test(tag)) {
      return tag.match(/\bcontent\s*=\s*(["'])(.*?)\1/i)?.[2] || "";
    }
  }
  return "";
}

export function cmsFromGenerator(generator) {
  const match = /^(wordpress|drupal|joomla|shopify)!?\b/i.exec(generator.trim());
  return {
    cms: match?.[1].toLowerCase() || "",
    cmsVersion: /^(?:wordpress|drupal|joomla!?)\s+(\d+(?:\.\d+)*)/i.exec(generator.trim())?.[1] || "",
  };
}

export function siteSecurity({ headers = {}, cms = "", cmsVersion = "", wp = {}, observed, conflict, year = new Date().getUTCFullYear() }) {
  const evidence = [];
  const banner = headers["x-powered-by"] || "";
  const phpHeader = /\bPHP\b/i.test(banner);
  const versions = [...new Set([...banner.matchAll(/\bPHP\/(\d+\.\d+(?:\.\d+)?)(?![\w.-])/gi)].map((match) => match[1]))];
  const phpSession = /(?:^|[,\n]\s*)PHPSESSID=/i.test(headers["set-cookie"] || "");
  const likely = ["wordpress", "drupal", "joomla"].includes(cms) || wp.loginOpen || phpSession;
  if (phpHeader) evidence.push("The page advertises PHP in X-Powered-By.");
  if (versions.length) evidence.push(`Advertised PHP versions: ${versions.join(", ")}.`);
  if (cms) evidence.push(`Website fingerprint: ${cms}${cmsVersion ? ` ${cmsVersion}` : ""}.`);
  if (phpSession) evidence.push("The page sets a PHPSESSID cookie.");
  if (wp.loginOpen) evidence.push("A WordPress-style login form responded publicly.");
  if (wp.xmlrpcOpen) evidence.push("The XML-RPC endpoint returned a service signature.");
  if (conflict) evidence.push("Page and endpoint CMS fingerprints disagree.");
  if (versions.length > 1) evidence.push("The PHP banners disagree.");
  const version = versions.length === 1 ? versions[0] : "";
  const [major, minor, patch] = version.split(".").map(Number);
  const years = supportYears[`${major}.${minor}`];
  let support = "Unknown";
  if (years) support = year <= years[0] ? "Active support" : year <= years[1] ? "Security fixes only" : "End of life";
  else if (version && (major < 8 || (major === 8 && minor < 2))) support = "End of life";
  const fixedPatch = { 1: 29, 2: 20, 3: 8 }[minor];
  const advisories = major === 8 && Number.isInteger(patch) && patch < fixedPatch ? [{
    name: "PHP CGI argument injection advisory",
    cve: "CVE-2024-4577",
    severity: "Critical (advisory)",
    confidence: "Version signal only",
    evidence: `Public PHP banner reports ${version}.`,
    applicability: "Potential upstream version match. Deployment configuration and vendor backports are unknown.",
    prerequisites: "An affected PHP CGI build and Windows configuration described in the advisory.",
    remediation: "Verify the installed package and vendor patches. Upgrade to a current supported package.",
    reference: "https://www.cve.org/CVERecord?id=CVE-2024-4577",
  }] : [];
  return {
    platform: cms || "Unknown", cms: cms || "Unknown", cmsVersion: cmsVersion || "Unknown",
    wordpress: conflict ? "Unknown" : cms === "wordpress" ? "Yes" : cms ? "No" : "Unknown",
    php: phpHeader ? "Confirmed" : likely ? "Likely" : observed ? "Not Detected" : "Unknown",
    version, support, evidence, advisories,
    versionConfidence: versions.length > 1 ? "Conflicting banners" : version ? "Public header only" : "Unknown",
    references: phpHeader || likely ? references : [],
  };
}
