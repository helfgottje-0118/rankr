// CVE.org, OSV.dev, GitHub Security Advisories, CISA KEV and FIRST EPSS clients.
import { fetchJSON, severityFromScore } from "./http.js";

// ---------------- CVE.org (CVE Services / MITRE CNA records) ----------------
export function normalizeCveOrg(rec) {
  const cna = rec?.containers?.cna || {};
  const adp = rec?.containers?.adp || [];
  const metrics = [...(cna.metrics || []), ...adp.flatMap((a) => a.metrics || [])];
  let cvss = null;
  for (const m of metrics) {
    const x = m.cvssV4_0 || m.cvssV3_1 || m.cvssV3_0 || m.cvssV2_0;
    if (x) { cvss = { score: x.baseScore, vector: x.vectorString, version: x.version }; break; }
  }
  const cwes = [...new Set([...(cna.problemTypes || []), ...adp.flatMap((a) => a.problemTypes || [])]
    .flatMap((p) => p.descriptions || []).map((d) => d.cweId).filter(Boolean))];
  const affected = (cna.affected || []).map((a) => {
    const ranges = [];
    const versions = [];
    for (const v of a.versions || []) {
      if (v.status !== "affected") continue;
      if (v.lessThan || v.lessThanOrEqual) {
        ranges.push({ introduced: v.version && v.version !== "0" && v.version !== "*" ? v.version : undefined, fixed: v.lessThan, lastAffected: v.lessThanOrEqual });
      } else if (v.version && v.version !== "*") versions.push(v.version);
    }
    return { vendor: a.vendor, product: a.product, package: a.packageName, ranges, versions, defaultStatus: a.defaultStatus };
  });
  const desc = (cna.descriptions || []).find((d) => d.lang?.startsWith("en"))?.value || "";
  return {
    id: rec?.cveMetadata?.cveId,
    aliases: [],
    source: "cve.org",
    title: cna.title || desc.slice(0, 140),
    description: desc,
    published: rec?.cveMetadata?.datePublished,
    modified: rec?.cveMetadata?.dateUpdated,
    status: rec?.cveMetadata?.state,
    cvss,
    severity: severityFromScore(cvss?.score),
    cwes,
    references: (cna.references || []).map((r) => r.url),
    affected,
    assigner: rec?.cveMetadata?.assignerShortName,
  };
}

export const cveOrg = {
  byCve: async (id) => {
    const rec = await fetchJSON(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`);
    if (rec.__notFound) return [];
    return [normalizeCveOrg(rec)];
  },
};

// ---------------- OSV.dev ----------------
export function normalizeOsv(v, queriedPackage) {
  let cvss = null;
  const sev = (v.severity || [])[0];
  if (sev && sev.score) cvss = { score: scoreFromVector(sev.score), vector: sev.score, version: sev.type };
  const dbSev = v.database_specific?.severity;
  const affected = (v.affected || []).map((a) => ({
    ecosystem: a.package?.ecosystem,
    package: a.package?.name,
    purl: a.package?.purl,
    ranges: (a.ranges || []).filter((r) => r.type !== "GIT").map((r) => {
      // OSV events are an ordered list; collapse into introduced/fixed pairs.
      const out = [];
      let cur = {};
      for (const e of r.events || []) {
        if (e.introduced !== undefined) { if (Object.keys(cur).length) out.push(cur); cur = { introduced: e.introduced }; }
        if (e.fixed !== undefined) { cur.fixed = e.fixed; out.push(cur); cur = {}; }
        if (e.last_affected !== undefined) { cur.lastAffected = e.last_affected; out.push(cur); cur = {}; }
      }
      if (Object.keys(cur).length) out.push(cur);
      return out;
    }).flat(),
    versions: a.versions || [],
  }));
  return {
    id: v.id,
    aliases: v.aliases || [],
    source: "osv",
    title: v.summary || (v.details || "").slice(0, 140),
    description: v.details || v.summary || "",
    published: v.published,
    modified: v.modified,
    cvss,
    severity: cvss?.score ? severityFromScore(cvss.score) : (dbSev ? String(dbSev).toLowerCase().replace("moderate", "medium") : "unknown"),
    cwes: v.database_specific?.cwe_ids || [],
    references: (v.references || []).map((r) => r.url),
    affected,
    queriedPackage,
  };
}

// Compute a CVSS v3 base score from a vector string (OSV gives vectors, not scores).
export function scoreFromVector(vector) {
  if (typeof vector === "number") return vector;
  const m = String(vector).match(/^CVSS:3\.[01]\/(.*)$/);
  if (!m) return null;
  const p = Object.fromEntries(m[1].split("/").map((kv) => kv.split(":")));
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[p.AV];
  const AC = { L: 0.77, H: 0.44 }[p.AC];
  const UI = { N: 0.85, R: 0.62 }[p.UI];
  const changed = p.S === "C";
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[p.PR];
  const CIA = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - CIA[p.C]) * (1 - CIA[p.I]) * (1 - CIA[p.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * AV * AC * PR * UI;
  if ([AV, AC, UI, PR].some((x) => x === undefined)) return null;
  if (impact <= 0) return 0;
  const roundup = (x) => Math.ceil(x * 10 - 1e-9) / 10;
  return changed ? roundup(Math.min(1.08 * (impact + expl), 10)) : roundup(Math.min(impact + expl, 10));
}

export const osv = {
  byId: async (id) => {
    const v = await fetchJSON(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
    return v.__notFound ? [] : [normalizeOsv(v)];
  },
  // With a version, OSV evaluates affected ranges server-side => results are confirmed.
  byPackage: async ({ name, ecosystem, version }) => {
    const body = { package: { name, ...(ecosystem ? { ecosystem } : {}) }, ...(version ? { version } : {}) };
    const out = [];
    let pageToken;
    for (let i = 0; i < 10; i++) {
      const data = await fetchJSON("https://api.osv.dev/v1/query", { method: "POST", body: pageToken ? { ...body, page_token: pageToken } : body });
      out.push(...(data.vulns || []).map((v) => normalizeOsv(v, { name, ecosystem, version })));
      pageToken = data.next_page_token;
      if (!pageToken) break;
    }
    return out;
  },
  batch: async (queries) => {
    // queries: [{name, ecosystem, version}]
    const results = [];
    for (let i = 0; i < queries.length; i += 500) {
      const chunk = queries.slice(i, i + 500);
      const data = await fetchJSON("https://api.osv.dev/v1/querybatch", { method: "POST", body: { queries: chunk.map((q) => ({ package: { name: q.name, ecosystem: q.ecosystem }, version: q.version })) } });
      (data.results || []).forEach((r, j) => results.push({ query: chunk[j], ids: (r.vulns || []).map((v) => v.id) }));
    }
    return results;
  },
};

// ---------------- GitHub Security Advisories ----------------
// Uses the GitHub REST API when GITHUB_TOKEN is set; OSV mirrors every reviewed GHSA
// record, so we fall back to OSV for GHSA ids and CVE aliases when GitHub is unreachable.
export function normalizeGhsa(a) {
  return {
    id: a.ghsa_id,
    aliases: [a.cve_id].filter(Boolean),
    source: "ghsa",
    title: a.summary,
    description: a.description || "",
    published: a.published_at,
    modified: a.updated_at,
    cvss: a.cvss?.score ? { score: a.cvss.score, vector: a.cvss.vector_string, version: "3.x" } : null,
    severity: a.severity === "moderate" ? "medium" : a.severity,
    cwes: (a.cwes || []).map((c) => c.cwe_id),
    references: [a.html_url, ...(a.references || [])].filter(Boolean),
    affected: (a.vulnerabilities || []).map((v) => ({
      ecosystem: v.package?.ecosystem,
      package: v.package?.name,
      rangeExpr: v.vulnerable_version_range,
      ranges: parseGhsaRange(v.vulnerable_version_range, v.first_patched_version),
      versions: [],
    })),
  };
}

export function parseGhsaRange(expr, firstPatched) {
  if (!expr) return [];
  const r = {};
  for (const part of String(expr).split(",").map((s) => s.trim())) {
    const m = part.match(/^(>=|>|<=|<|=)\s*(.+)$/);
    if (!m) continue;
    if (m[1] === ">=") r.introduced = m[2];
    if (m[1] === ">") r.startExcluding = m[2];
    if (m[1] === "<") r.fixed = m[2];
    if (m[1] === "<=") r.lastAffected = m[2];
    if (m[1] === "=") { r.introduced = m[2]; r.lastAffected = m[2]; }
  }
  if (!r.fixed && firstPatched) r.fixed = typeof firstPatched === "string" ? firstPatched : firstPatched.identifier;
  return [r];
}

export const ghsa = {
  search: async ({ cve, ghsaId, ecosystem, pkg, severity, cwe }) => {
    if (process.env.GITHUB_TOKEN) {
      try {
        if (ghsaId) {
          const a = await fetchJSON(`https://api.github.com/advisories/${ghsaId}`, { headers: { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } });
          return a.__notFound ? [] : [normalizeGhsa(a)];
        }
        const qs = new URLSearchParams({ per_page: "50" });
        if (cve) qs.set("cve_id", cve);
        if (ecosystem) qs.set("ecosystem", ecosystem.toLowerCase());
        if (pkg) qs.set("affects", pkg);
        if (severity) qs.set("severity", severity === "medium" ? "medium" : severity);
        if (cwe) qs.set("cwes", String(cwe).replace(/^CWE-/i, ""));
        const list = await fetchJSON(`https://api.github.com/advisories?${qs}`, { headers: { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } });
        return (Array.isArray(list) ? list : []).map(normalizeGhsa);
      } catch (e) {
        if (!(ghsaId || cve)) throw e;
      }
    }
    // Fallback via OSV mirror.
    if (ghsaId) return (await osv.byId(ghsaId)).map((r) => ({ ...r, source: "ghsa(via osv)" }));
    if (cve) {
      const rec = await osv.byId(cve);
      const ids = rec.flatMap((r) => [r.id, ...r.aliases]).filter((x) => x.startsWith("GHSA-"));
      const out = [];
      for (const id of [...new Set(ids)].slice(0, 5)) out.push(...(await osv.byId(id)).map((r) => ({ ...r, source: "ghsa(via osv)" })));
      return out;
    }
    throw new Error("GitHub advisory search needs GITHUB_TOKEN (package/severity search); CVE/GHSA lookups fall back to OSV");
  },
};

// ---------------- CISA Known Exploited Vulnerabilities ----------------
let kevMemo = null;
export const kev = {
  catalog: async () => {
    if (kevMemo) return kevMemo;
    const data = await fetchJSON("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { ttlMs: 12 * 3600e3, timeoutMs: 60000 });
    kevMemo = new Map((data.vulnerabilities || []).map((v) => [v.cveID, v]));
    return kevMemo;
  },
  lookup: async (cveIds) => {
    const cat = await kev.catalog();
    const out = {};
    for (const id of cveIds) {
      const v = cat.get(id);
      if (v) out[id] = { dateAdded: v.dateAdded, dueDate: v.dueDate, vendorProject: v.vendorProject, product: v.product, name: v.vulnerabilityName, ransomware: v.knownRansomwareCampaignUse, requiredAction: v.requiredAction };
    }
    return out;
  },
  search: async ({ keyword, since }) => {
    const cat = await kev.catalog();
    const k = keyword ? keyword.toLowerCase() : null;
    return [...cat.values()].filter((v) => (!k || `${v.vendorProject} ${v.product} ${v.vulnerabilityName}`.toLowerCase().includes(k)) && (!since || v.dateAdded >= since));
  },
};

// ---------------- FIRST EPSS ----------------
export const epss = {
  lookup: async (cveIds) => {
    const ids = cveIds.filter((c) => /^CVE-\d{4}-\d+$/.test(c));
    const out = {};
    for (let i = 0; i < ids.length; i += 100) {
      const chunk = ids.slice(i, i + 100);
      const data = await fetchJSON(`https://api.first.org/data/v1/epss?cve=${chunk.join(",")}`, { ttlMs: 24 * 3600e3 });
      for (const d of data.data || []) out[d.cve] = { epss: Number(d.epss), percentile: Number(d.percentile), date: d.date };
    }
    return out;
  },
};
