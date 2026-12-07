import { cmsFromGenerator, generatorFromHtml, siteSecurity } from "./site-security.js";
import { candidateKey, host, inspectBusiness, scopedEmail, verifyLocation } from "./geography.js";

function safeUrl(value) {
  try {
    const url = new URL(value);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.port ||
        !url.hostname.includes(".")) return null;
    url.hash = "";
    return String(url);
  } catch { return null; }
}

export async function eachBounded(items, limit, work, signal) {
  const results = [];
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (!signal?.aborted && next < items.length) {
      const index = next++;
      results[index] = await work(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

function text(value) {
  return String(value || "").replace(/<[^>]+>/g, "").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim().slice(0, 160);
}

export function passiveAudit(site, url) {
  const page = site.pages.find(item => String(item.url) === url) || site.pages[0];
  const reachability = site.observedReachability || site.reachability;
  if (!page) return { state: "Failed", reachability, findings: [], score: null };
  const html = page.html;
  const title = text(html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1]);
  const checks = [
    [new URL(page.url).protocol === "https:", "Observed page uses HTTP"],
    [Boolean(title), "Page title missing"],
    [/<meta\b[^>]*\bname\s*=\s*["']viewport["']/i.test(html), "Viewport metadata missing"],
    [/<meta\b[^>]*\bname\s*=\s*["']description["']/i.test(html), "Description metadata missing"],
  ];
  const candidateEmails = [...site.pages.flatMap(item => item.html.match(/mailto:[^\s"'<>?]+/gi) || [])]
    .map(value => value.slice(7));
  const email = candidateEmails.map(value => scopedEmail(value, url)).find(Boolean) || "";
  return {
    state: "Partial",
    siteSecurity: siteSecurity({ ...cmsFromGenerator(generatorFromHtml(html)), headers: page.headers, observed: true }),
    title,
    reachability,
    score: Math.round(100 * checks.filter(([passed]) => passed).length / checks.length),
    findings: checks.filter(([passed]) => !passed).map(([, message]) => ({ category: "page metadata", points: 0, message })),
    email,
    emailStatus: candidateEmails.some(value => !scopedEmail(value, url)) ? "Unverified email domain omitted" : "",
  };
}

function toLead(candidate, location, audit) {
  const { state, findings, title, reachability, email, emailStatus } = audit;
  return {
    id: candidate.key,
    domain: host(candidate.url), url: candidate.url,
    businessName: title || text(candidate.title) || host(candidate.url),
    title: title || "",
    siteSecurity: audit.siteSecurity,
    city: location.address.city, state: location.address.state,
    location, requestedLocation: candidate.scope,
    reachability, pageReachability: audit.pageReachability || reachability, auditStatus: state,
    industry: candidate.what, email, emailStatus, phone: "",
    query: candidate.query, discoveryStatus: "Discovered", manualReview: true,
    recommended: false, score: null, partialScore: audit.score,
    verdict: state === "Partial" ? "Partial audit" : "Audit pending review",
    issuesFoundCount: findings.length, topIssues: findings.map(item => item.message), findings,
    checkedAt: new Date().toISOString(),
  };
}

export async function discoverLeads(jobs, { search, inspect = inspectBusiness, verify = verifyLocation, audit = passiveAudit,
  count, signal, progress = () => {} }) {
  const providers = [];
  let searched = 0;
  const batches = await eachBounded(jobs, 3, async job => {
    try {
      const response = await search(job.variant);
      providers.push(...(response.providers || []).map(provider => ({ ...provider, query: job.variant })));
      return (response.candidates || response.results || []).map(result => ({ ...result,
        scope: job.scope, what: job.what, query: job.query }));
    } catch (error) {
      providers.push({ query: job.variant, status: "Provider request failed", errors: [error.code || error.name] });
      return [];
    } finally {
      progress({ phase: "Discovery", finished: ++searched, total: jobs.length });
    }
  }, signal);

  const categories = { discovered: 0, duplicate: 0, invalid: 0, pending: 0, processed: 0,
    outside: 0, conflicting: 0, unverified: 0, verified: 0, reachable: 0, unreachable: 0,
    completed: 0, partial: 0, failed: 0, scored: 0 };
  const candidates = new Map(), diagnostics = [];
  for (const candidate of batches.flat()) {
    categories.discovered++;
    const url = safeUrl(candidate.url);
    if (!url) {
      categories.invalid++;
      diagnostics.push({ url: String(candidate.url || "").slice(0, 250), status: "Invalid URL" });
      continue;
    }
    const key = candidateKey(url, candidate.scope);
    if (candidates.has(key)) {
      categories.duplicate++;
      diagnostics.push({ url, status: "Duplicate", provider: candidate.provider });
      continue;
    }
    candidates.set(key, { ...candidate, url, key });
  }
  const queue = [...candidates.values()];
  const limited = queue.slice(0, count);
  const evidence = new Map();
  const verified = [];
  const needsVerification = [];
  let checked = 0;
  await eachBounded(limited, 6, async candidate => {
    let site, location;
    try {
      if (!evidence.has(candidate.url)) evidence.set(candidate.url, Promise.resolve().then(() => inspect(candidate.url)));
      site = await evidence.get(candidate.url);
      location = await verify(site.addresses, candidate.scope);
    } catch (error) {
      location = { status: "Unverified location", detail: error.code || error.name };
    }
    if (location.status === "Verified match" && /dent(?:ist|al|istry)/i.test(candidate.what) && site.pages.length &&
        !site.pages.some(page => /dent(?:ist|al|istry|ures)/i.test(page.html.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, "")))) {
      location = { status: "Unverified location", detail: "Business category needs independent review" };
    }
    categories.processed++;
    if (site?.observedReachability?.reachable || site?.reachability?.reachable) categories.reachable++;
    else categories.unreachable++;
    if (location.status === "Verified match") {
      categories.verified++;
      verified.push({ candidate, site, location });
    } else {
      const bucket = location.status === "Outside search area" ? "outside" :
        location.status === "Conflicting location" ? "conflicting" : "unverified";
      categories[bucket]++;
      const record = { url: candidate.url, requestedLocation: candidate.scope, status: location.status,
        reachability: site?.reachability, observedLocation: location.address, detail: location.detail };
      if (bucket !== "outside") needsVerification.push(record);
      diagnostics.push(record);
    }
    progress({ phase: "Geographic verification", finished: ++checked, total: limited.length });
  }, signal);
  categories.pending = queue.length - categories.processed;
  for (const candidate of queue.slice(categories.processed)) {
    diagnostics.push({ url: candidate.url, status: "Awaiting processing" });
  }

  let audited = 0;
  const leads = await eachBounded(verified, 6, async ({ candidate, site, location }) => {
    let result;
    try {
      result = await audit(site, candidate.url);
    } catch (error) {
      result = { state: "Failed", reachability: site.reachability, findings: [], score: null,
        pageReachability: { ...site.reachability, status: "Internal audit error", code: error.name } };
    }
    const bucket = result.state === "Complete" ? "completed" : result.state === "Partial" ? "partial" : "failed";
    categories[bucket]++;
    if (Number.isFinite(result.score)) categories.scored++;
    const lead = toLead(candidate, location, { ...result, pageReachability: result.pageReachability || site.reachability });
    diagnostics.push({ url: candidate.url, requestedLocation: candidate.scope, status: location.status,
      audit: result.state, reachability: lead.pageReachability });
    progress({ phase: "Website checks", finished: ++audited, total: verified.length });
    return lead;
  }, signal);
  return { categories, providers, diagnostics, needsVerification, leads: leads.sort((a, b) =>
    (a.partialScore ?? 101) - (b.partialScore ?? 101) || a.domain.localeCompare(b.domain)) };
}
