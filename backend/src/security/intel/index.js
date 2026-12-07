// Vulnerability intelligence aggregator.
// Queries every relevant source in parallel, merges records that describe the same
// vulnerability (by CVE id / aliases), enriches with CISA KEV + EPSS, and labels every
// match as confirmed / speculative / not-affected relative to the queried version.
import { nvd } from "./nvd.js";
import { cveOrg, osv, ghsa, kev, epss } from "./sources.js";
import { wpscan, wordfence, wporg } from "./wordpress.js";
import { safeSource, severityFromScore } from "./http.js";
import { inRange } from "../version.js";

const SEV_ORDER = { unknown: 0, none: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function canonicalId(r) {
  const all = [r.id, ...(r.aliases || [])];
  return all.find((x) => /^CVE-\d{4}-\d+$/.test(x)) || r.id;
}

function merge(records) {
  const groups = new Map();
  for (const r of records) {
    const key = canonicalId(r);
    const g = groups.get(key);
    if (!g) {
      groups.set(key, { ...r, id: key, aliases: [...new Set([r.id, ...(r.aliases || [])].filter((a) => a !== key))], sources: [r.source], affected: [...(r.affected || [])], references: [...(r.references || [])], cwes: [...(r.cwes || [])] });
      continue;
    }
    g.sources = [...new Set([...g.sources, r.source])];
    g.aliases = [...new Set([...g.aliases, r.id, ...(r.aliases || [])].filter((a) => a !== key))];
    g.cwes = [...new Set([...g.cwes, ...(r.cwes || [])])];
    g.references = [...new Set([...g.references, ...(r.references || [])])];
    g.affected.push(...(r.affected || []));
    // Prefer NVD's score when present, else the highest available.
    if (!g.cvss || (r.source === "nvd" && r.cvss) || (r.cvss && !g.cvss.score)) g.cvss = r.cvss || g.cvss;
    if (!g.description || g.description.length < (r.description || "").length) g.description = r.description;
    if (!g.title || g.title === g.id) g.title = r.title;
    g.published = g.published || r.published;
  }
  for (const g of groups.values()) g.severity = g.cvss?.score != null ? severityFromScore(g.cvss.score) : g.severity || "unknown";
  return [...groups.values()];
}

// Decide whether `version` of `product` (or package) is affected by record r.
export function matchStatus(r, { product, pkg, version } = {}) {
  if (!version) return { status: "speculative", reason: "no version supplied; listed because it matched the search terms" };
  const needle = (pkg || product || "").toLowerCase();
  const candidates = (r.affected || []).filter((a) => {
    if (!needle) return true;
    const names = [a.package, a.product, a.purl].filter(Boolean).map((x) => String(x).toLowerCase());
    return names.some((n) => n === needle || n.endsWith("/" + needle) || n.endsWith(":" + needle) || n.replace(/[-_ ]/g, "") === needle.replace(/[-_ ]/g, ""));
  });
  if (!candidates.length) return { status: "speculative", reason: `no structured affected-product data for "${needle || "?"}"; keyword match only` };
  let sawRangeData = false;
  for (const a of candidates) {
    if ((a.versions || []).includes(version)) return { status: "confirmed", reason: `${version} is listed as an affected version by ${r.sources?.join(", ") || r.source}` };
    for (const range of a.ranges || []) {
      const res = inRange(version, range);
      if (res === null) continue;
      sawRangeData = true;
      if (res) return { status: "confirmed", reason: `${version} falls within published affected range ${fmtRange(range)}` };
    }
    if ((a.versions || []).length) sawRangeData = true;
  }
  if (sawRangeData) return { status: "not-affected", reason: `${version} is outside every published affected range` };
  return { status: "speculative", reason: "product matched but the source publishes no version ranges" };
}

export function fmtRange(r) {
  const lo = r.introduced || r.startIncluding ? `>= ${r.introduced || r.startIncluding}` : r.startExcluding ? `> ${r.startExcluding}` : "";
  const hi = r.fixed || r.endExcluding ? `< ${r.fixed || r.endExcluding}` : r.lastAffected || r.endIncluding ? `<= ${r.lastAffected || r.endIncluding}` : "";
  return [lo, hi].filter(Boolean).join(", ") || "(all versions)";
}

async function enrich(records) {
  const ids = records.map((r) => r.id).filter((id) => /^CVE-/.test(id));
  const [k, e] = await Promise.all([safeSource("cisa-kev", () => kev.lookup(ids)), safeSource("epss", () => epss.lookup(ids))]);
  for (const r of records) {
    r.kev = (k.ok && k.results[r.id]) || r.kevInNvd || null;
    r.epss = (e.ok && e.results[r.id]) || null;
  }
  return [k, e].map(({ source, ok, error, ms }) => ({ source, ok, error, ms, count: undefined }));
}

export async function lookupCve(id) {
  const cve = String(id).trim().toUpperCase();
  const isGhsa = /^GHSA-/i.test(id);
  const sources = await Promise.all(isGhsa
    ? [safeSource("ghsa", () => ghsa.search({ ghsaId: id })), safeSource("osv", () => osv.byId(id))]
    : [
      safeSource("nvd", () => nvd.byCve(cve)),
      safeSource("cve.org", () => cveOrg.byCve(cve)),
      safeSource("osv", () => osv.byId(cve)),
      safeSource("ghsa", () => ghsa.search({ cve })),
    ]);
  const records = merge(sources.flatMap((s) => s.results));
  const enrichStatus = await enrich(records);
  return { query: { id }, records, sources: [...sources.map(statusOf), ...enrichStatus] };
}

function statusOf(s) {
  return { source: s.source, ok: s.ok, error: s.error, count: s.results.length, ms: s.ms };
}

// q: { cve, cwe, software, vendor, package, ecosystem, version, severity, since, until, wpType, wpSlug, limit }
export async function searchVulns(q = {}) {
  if (q.cve) {
    const r = await lookupCve(q.cve);
    for (const rec of r.records) rec.match = matchStatus(rec, { product: q.software, pkg: q.package, version: q.version });
    return r;
  }
  const jobs = [];
  if (q.package && q.ecosystem) jobs.push(safeSource("osv", () => osv.byPackage({ name: q.package, ecosystem: q.ecosystem, version: q.version })));
  if (q.package && q.ecosystem && process.env.GITHUB_TOKEN) jobs.push(safeSource("ghsa", () => ghsa.search({ ecosystem: q.ecosystem, pkg: q.package, severity: q.severity, cwe: q.cwe })));
  if (q.wpSlug) {
    const type = q.wpType || "plugin";
    jobs.push(safeSource("wpscan", () => wpscan.component(type, q.wpSlug)));
    jobs.push(safeSource("wordfence", () => wordfence.component(type, q.wpSlug)));
    jobs.push(safeSource("nvd", () => nvd.search({ keyword: q.wpSlug.replace(/-/g, " ") + " wordpress", limit: q.limit || 100 })));
    if (type === "core" && q.version) jobs.push(safeSource("wordpress.org", async () => { const s = await wporg.coreStatus(q.version); return [{ __meta: true, ...s }]; }));
  }
  const keyword = q.software || (q.package && !q.ecosystem ? q.package : null);
  if (keyword || q.cwe || (q.severity && !q.package) || q.since || q.until) {
    if (!q.wpSlug) jobs.push(safeSource("nvd", () => nvd.search({ keyword, cwe: q.cwe, severity: q.severity, pubStart: q.since, pubEnd: q.until, limit: q.limit || 50 })));
    if (keyword && !q.wpSlug) jobs.push(safeSource("cisa-kev(search)", () => kev.search({ keyword, since: q.since }).then((l) => l.map((v) => ({ id: v.cveID, aliases: [], source: "cisa-kev", title: v.vulnerabilityName, description: v.shortDescription, published: v.dateAdded, cvss: null, severity: "unknown", cwes: v.cwes || [], references: [], affected: [{ vendor: v.vendorProject, product: v.product, ranges: [], versions: [] }] })))));
  }
  if (!jobs.length) throw new Error("Provide at least one of: cve, cwe, software, package+ecosystem, wpSlug, severity, since/until");
  const sources = await Promise.all(jobs);
  const meta = sources.flatMap((s) => s.results.filter((r) => r.__meta));
  let records = merge(sources.flatMap((s) => s.results.filter((r) => !r.__meta)));
  // Client-side filters so every source honours the same query.
  if (q.severity) records = records.filter((r) => SEV_ORDER[r.severity] >= SEV_ORDER[q.severity.toLowerCase()] || r.severity === "unknown" && r.sources.includes("cisa-kev"));
  if (q.cwe) { const c = q.cwe.toUpperCase().startsWith("CWE-") ? q.cwe.toUpperCase() : `CWE-${q.cwe}`; records = records.filter((r) => !r.cwes.length || r.cwes.includes(c)); }
  if (q.since) records = records.filter((r) => !r.published || r.published >= q.since);
  if (q.until) records = records.filter((r) => !r.published || r.published.slice(0, 10) <= q.until);
  for (const r of records) r.match = matchStatus(r, { product: q.wpSlug || q.software, pkg: q.package, version: q.version });
  if (q.version) records = records.filter((r) => r.match.status !== "not-affected" || q.includeUnaffected);
  const enrichStatus = await enrich(records);
  records.sort((a, b) => (b.match?.status === "confirmed") - (a.match?.status === "confirmed") || (b.cvss?.score || 0) - (a.cvss?.score || 0));
  return { query: q, records: records.slice(0, q.limit || 200), meta, sources: [...sources.map(statusOf), ...enrichStatus] };
}

export { nvd, cveOrg, osv, ghsa, kev, epss, wpscan, wordfence, wporg };
