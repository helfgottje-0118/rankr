export const kevSource = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export async function fetchKev() {
  const response = await fetch(kevSource, { redirect: "error", signal: AbortSignal.timeout(12000) });
  if (!response.ok || !response.body) throw new Error("CISA KEV feed unavailable.");
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > 5 * 1024 * 1024) throw new Error("CISA KEV feed exceeded the size limit.");
    chunks.push(chunk);
  }
  const feed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (typeof feed.catalogVersion !== "string" || !Array.isArray(feed.vulnerabilities) ||
      !feed.vulnerabilities.length || feed.vulnerabilities.length !== feed.count) {
    throw new Error("Invalid CISA KEV catalog.");
  }
  const entries = new Map();
  for (const row of feed.vulnerabilities) {
    if (!/^CVE-\d{4}-\d{4,}$/.test(row.cveID) || typeof row.vulnerabilityName !== "string" ||
        typeof row.dateAdded !== "string") throw new Error("Invalid CISA KEV entry.");
    entries.set(row.cveID, { id: row.cveID, title: row.vulnerabilityName, dateAdded: row.dateAdded });
  }
  return { id: "cisa-kev", version: feed.catalogVersion, retrievedAt: new Date().toISOString(),
    source: kevSource, entries: [...entries.values()] };
}
