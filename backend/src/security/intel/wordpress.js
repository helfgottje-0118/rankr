// WordPress-specific intelligence: WPScan API (token required, see licensing note),
// Wordfence Intelligence v3 (free API key), WordPress.org plugin/theme metadata and
// the WordPress.org core version security status (stable-check).
//
// Licensing: the WPScan API free tier is limited to non-commercial use and 25 requests
// per day; commercial use requires a paid WPScan licence. Wordfence Intelligence data is
// free to use under its terms but requires attribution. RANKR only calls these APIs
// when the operator supplies their own key (WPSCAN_API_TOKEN / WORDFENCE_API_KEY).
import { fetchJSON, severityFromScore } from "./http.js";
import { inRange } from "../version.js";

// ---------------- WPScan ----------------
function wpscanHeaders() {
  if (!process.env.WPSCAN_API_TOKEN) throw new Error("WPSCAN_API_TOKEN not set (WPScan API requires a token; free tier is non-commercial, 25 req/day)");
  return { authorization: `Token token=${process.env.WPSCAN_API_TOKEN}` };
}

function normalizeWpscan(v, type, slug) {
  return {
    id: (v.references?.cve || []).map((c) => `CVE-${c}`)[0] || `WPVDB-${v.id}`,
    aliases: [`WPVDB-${v.id}`, ...(v.references?.cve || []).map((c) => `CVE-${c}`)],
    source: "wpscan",
    title: v.title,
    description: v.description || v.title,
    published: v.created_at,
    modified: v.updated_at,
    cvss: v.cvss?.score ? { score: Number(v.cvss.score), vector: v.cvss.vector, version: "3.1" } : null,
    severity: severityFromScore(v.cvss?.score),
    cwes: (v.cwe || []).map((c) => `CWE-${c}`),
    references: [...(v.references?.url || [])],
    affected: [{ ecosystem: `wordpress-${type}`, package: slug, ranges: [{ introduced: v.introduced_in || undefined, fixed: v.fixed_in || undefined }], versions: [] }],
    vulnType: v.vuln_type,
  };
}

export const wpscan = {
  component: async (type, slug) => {
    const path = type === "core" ? `wordpresses/${String(slug).replace(/\./g, "")}` : `${type}s/${encodeURIComponent(slug)}`;
    const data = await fetchJSON(`https://wpscan.com/api/v3/${path}`, { headers: wpscanHeaders(), ttlMs: 24 * 3600e3 });
    if (data.__notFound) return [];
    const entry = Object.values(data)[0] || {};
    return (entry.vulnerabilities || []).map((v) => normalizeWpscan(v, type, slug));
  },
};

// ---------------- Wordfence Intelligence v3 ----------------
let wfMemo = null;
async function wordfenceFeed() {
  if (wfMemo) return wfMemo;
  if (!process.env.WORDFENCE_API_KEY) throw new Error("WORDFENCE_API_KEY not set (free key from wordfence.com/threat-intel)");
  const data = await fetchJSON("https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production", {
    headers: { authorization: `Bearer ${process.env.WORDFENCE_API_KEY}` }, ttlMs: 24 * 3600e3, timeoutMs: 180000,
  });
  wfMemo = Object.values(data);
  return wfMemo;
}

function normalizeWordfence(v, sw) {
  const ranges = Object.values(sw.affected_versions || {}).map((r) => ({
    [r.from_inclusive ? "introduced" : "startExcluding"]: r.from_version === "*" ? undefined : r.from_version,
    [r.to_inclusive ? "lastAffected" : "fixed"]: r.to_version === "*" ? undefined : r.to_version,
  }));
  return {
    id: (v.cve || "").startsWith("CVE-") ? v.cve : `WF-${v.id}`,
    aliases: [`WF-${v.id}`, v.cve].filter(Boolean),
    source: "wordfence",
    title: v.title,
    description: v.description || v.title,
    published: v.published,
    modified: v.updated,
    cvss: v.cvss?.score ? { score: v.cvss.score, vector: v.cvss.vector, version: "3.1" } : null,
    severity: (v.cvss?.rating || severityFromScore(v.cvss?.score) || "unknown").toLowerCase(),
    cwes: v.cwe?.id ? [`CWE-${v.cwe.id}`] : [],
    references: v.references || [],
    affected: [{ ecosystem: `wordpress-${sw.type}`, package: sw.slug, ranges, versions: [], patchedVersions: sw.patched_versions || [] }],
  };
}

export const wordfence = {
  component: async (type, slug) => {
    const feed = await wordfenceFeed();
    const out = [];
    for (const v of feed) for (const sw of v.software || []) if (sw.type === type && sw.slug === slug) out.push(normalizeWordfence(v, sw));
    return out;
  },
};

// ---------------- WordPress.org ----------------
export const wporg = {
  pluginInfo: async (slug) => {
    const d = await fetchJSON(`https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug=${encodeURIComponent(slug)}&fields[versions]=1&fields[sections]=0`, { ttlMs: 6 * 3600e3 });
    if (d.__notFound || d.error) return { slug, error: d.error || "not found", closed: /closed/i.test(d.error || "") };
    return { slug, name: d.name, version: d.version, versions: Object.keys(d.versions || {}).filter((v) => v !== "trunk"), downloadLink: d.download_link, lastUpdated: d.last_updated, activeInstalls: d.active_installs, requiresPhp: d.requires_php };
  },
  themeInfo: async (slug) => {
    const d = await fetchJSON(`https://api.wordpress.org/themes/info/1.2/?action=theme_information&slug=${encodeURIComponent(slug)}&fields[versions]=1`, { ttlMs: 6 * 3600e3 });
    if (d.__notFound || d.error) return { slug, error: d.error || "not found" };
    return { slug, name: d.name, version: d.version, versions: Object.keys(d.versions || {}), downloadLink: d.download_link };
  },
  // WordPress.org's own security advisory status for each core release: latest / outdated / insecure.
  coreStatus: async (version) => {
    const d = await fetchJSON("https://api.wordpress.org/core/stable-check/1.0/", { ttlMs: 12 * 3600e3 });
    return version ? { version, status: d[version] || "unknown" } : d;
  },
  downloadUrl: (type, slug, version) =>
    type === "theme" ? `https://downloads.wordpress.org/theme/${slug}.${version}.zip` : `https://downloads.wordpress.org/plugin/${slug}${version ? "." + version : ""}.zip`,
};

// Decide whether a given installed version is affected by a WordPress advisory.
export function wpAffected(record, version) {
  if (!version) return { status: "speculative", reason: "no installed version known" };
  for (const a of record.affected || []) {
    for (const r of a.ranges || []) {
      const res = inRange(version, r);
      if (res === true) return { status: "confirmed", reason: `version ${version} within published range ${JSON.stringify(r)}` };
    }
  }
  return { status: "not-affected", reason: `version ${version} outside published ranges` };
}
