// Optional enrichment pass: attach CISA KEV and EPSS to findings that carry CVE ids.
import { kev, epss } from "./intel/sources.js";
import { safeSource } from "./intel/http.js";

export async function enrichFindings(findings) {
  const cves = [...new Set(findings.flatMap((f) => f.cves || []).filter((c) => /^CVE-\d{4}-\d+$/.test(c)))];
  if (!cves.length) return findings;
  const [k, e] = await Promise.all([safeSource("cisa-kev", () => kev.lookup(cves)), safeSource("epss", () => epss.lookup(cves))]);
  for (const f of findings) {
    for (const cve of f.cves || []) {
      if (k.ok && k.results[cve]) f.kev = k.results[cve];
      if (e.ok && e.results[cve] && (!f.epss || e.results[cve].epss > f.epss.epss)) f.epss = e.results[cve];
    }
  }
  return findings;
}
