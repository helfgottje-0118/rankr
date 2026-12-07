// NIST National Vulnerability Database — CVE API 2.0
// https://nvd.nist.gov/developers/vulnerabilities
import { fetchJSON, severityFromScore } from "./http.js";

const BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

function headers() {
  return process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
}

// Parse "cpe:2.3:a:vendor:product:version:..." into parts.
export function parseCpe(cpe) {
  const p = String(cpe).split(":");
  return { part: p[2], vendor: p[3], product: p[4], version: p[5] };
}

export function normalizeNvd(item) {
  const c = item.cve || item;
  const m = c.metrics || {};
  const metric = (m.cvssMetricV40 || [])[0] || (m.cvssMetricV31 || [])[0] || (m.cvssMetricV30 || [])[0] || (m.cvssMetricV2 || [])[0];
  const cvss = metric ? { score: metric.cvssData.baseScore, vector: metric.cvssData.vectorString, version: metric.cvssData.version } : null;
  const cwes = [...new Set((c.weaknesses || []).flatMap((w) => w.description.map((d) => d.value)).filter((v) => /^CWE-\d+$/.test(v)))];
  const affected = [];
  for (const conf of c.configurations || []) {
    for (const node of conf.nodes || []) {
      for (const cm of node.cpeMatch || []) {
        if (!cm.vulnerable) continue;
        const cpe = parseCpe(cm.criteria);
        const range = {};
        for (const k of ["versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"]) {
          if (cm[k]) range[k.replace("version", "").replace(/^./, (x) => x.toLowerCase())] = cm[k];
        }
        const exact = cpe.version && cpe.version !== "*" && cpe.version !== "-" ? cpe.version : null;
        affected.push({ vendor: cpe.vendor, product: cpe.product, cpe: cm.criteria, ranges: Object.keys(range).length ? [range] : [], versions: exact ? [exact] : [] });
      }
    }
  }
  return {
    id: c.id,
    aliases: [],
    source: "nvd",
    title: (c.descriptions || []).find((d) => d.lang === "en")?.value?.slice(0, 140) || c.id,
    description: (c.descriptions || []).find((d) => d.lang === "en")?.value || "",
    published: c.published,
    modified: c.lastModified,
    status: c.vulnStatus,
    cvss,
    severity: severityFromScore(cvss?.score),
    cwes,
    references: (c.references || []).map((r) => r.url),
    affected,
    kevInNvd: c.cisaExploitAdd ? { dateAdded: c.cisaExploitAdd, requiredAction: c.cisaRequiredAction } : null,
  };
}

async function query(params) {
  const qs = new URLSearchParams(params).toString();
  const data = await fetchJSON(`${BASE}?${qs}`, { headers: headers(), timeoutMs: 45000 });
  if (data.__notFound) return [];
  return (data.vulnerabilities || []).map(normalizeNvd);
}

export const nvd = {
  byCve: (id) => query({ cveId: id }),
  // NVD constrains pub/mod date windows to 120 days.
  search: ({ keyword, cwe, severity, pubStart, pubEnd, cpe, limit = 50 }) => {
    const p = { resultsPerPage: String(Math.min(limit, 2000)) };
    if (keyword) p.keywordSearch = keyword;
    if (cwe) p.cweId = cwe.toUpperCase().startsWith("CWE-") ? cwe.toUpperCase() : `CWE-${cwe}`;
    if (severity) p.cvssV3Severity = severity.toUpperCase();
    if (cpe) p.virtualMatchString = cpe;
    if (pubStart || pubEnd) {
      const end = pubEnd ? new Date(pubEnd) : new Date();
      let start = pubStart ? new Date(pubStart) : new Date(end.getTime() - 119 * 864e5);
      if (end - start > 120 * 864e5) start = new Date(end.getTime() - 119 * 864e5);
      p.pubStartDate = start.toISOString().replace("Z", "");
      p.pubEndDate = end.toISOString().replace("Z", "");
    }
    return query(p);
  },
};
