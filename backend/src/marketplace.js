import { createHash, randomUUID } from "node:crypto";

export const sources = {
  HackerOne: "https://hackerone.com/directory/programs",
  Bugcrowd: "https://bugcrowd.com/engagements",
  YesWeHack: "https://yeswehack.com/programs",
  Intigriti: "https://www.intigriti.com/programs",
  "Apple Security Bounty": "https://security.apple.com/bounty",
  "Google VRP": "https://bughunters.google.com/",
  "Microsoft Bug Bounty": "https://www.microsoft.com/en-us/msrc/bounty-programs",
  "Meta Bug Bounty": "https://www.facebook.com/whitehat",
  Independent: null,
};

const statusOptions = ["Open", "Paused", "Closed", "Unknown"];
const listFields = ["categories", "authorizedAssets", "excludedAssets", "technologies",
  "methods", "assetTypes", "qualifications"];
const textFields = ["rules", "restrictions"];
const changedFields = {
  rewards: "Published rewards changed", rewardKind: "Reward policy changed",
  authorizedAssets: "Authorized scope changed", excludedAssets: "Excluded scope changed",
  categories: "Eligible categories changed", status: "Program status changed",
  restrictions: "Testing restrictions changed", methods: "Permitted methods changed",
  rules: "Program rules changed", qualifications: "Qualifications changed",
};
const currencies = new Set(Intl.supportedValuesOf("currency"));
const maxAge = 30 * 86400000;

function reject(message) {
  throw Object.assign(new Error(message), { status: 400 });
}

function string(value, field, required = false) {
  if (value == null && !required) return "";
  if (typeof value !== "string" || value.length > 8000 || (required && !value.trim())) {
    reject(`Invalid ${field}.`);
  }
  return value.trim();
}

function list(value, key) {
  if (value == null) return [];
  if (!Array.isArray(value) || value.length > 500) reject(`Invalid ${key} list.`);
  return [...new Set(value.map(entry => string(entry, key, true)))].sort();
}

function officialUrl(value, platform) {
  let url;
  try { url = new URL(value); } catch { reject("Enter an official HTTPS policy URL."); }
  if (url.protocol !== "https:" || url.username || url.password || url.port) reject("Invalid policy URL.");
  const source = sources[platform];
  if (source) {
    const domain = new URL(source).hostname.replace(/^www\./, "");
    if (url.hostname !== domain && !url.hostname.endsWith(`.${domain}`)) reject("Use the official platform domain.");
  }
  url.hash = "";
  url.search = "";
  return url.href.replace(/\/$/, "");
}

function tier(input) {
  const { currency, min = null, max = null } = input || {};
  if (!currencies.has(currency) || [min, max].every(value => value === null) ||
      [min, max].some(value => value !== null && (!Number.isSafeInteger(value) || value <= 0 || value > 1e14)) ||
      (min !== null && max !== null && min > max)) reject("Invalid reward tier. Use positive integer hundredths of the stated currency unit.");
  return { currency, min, max, label: string(input.label, "reward label", true) };
}

export function snapshot(input, now = Date.now()) {
  const { platform, visibility = "Public", status = "Unknown", rewardKind = "unknown", rewards = [] } = input || {};
  if (!Object.hasOwn(sources, platform) || !["Public", "Private"].includes(visibility) ||
      !statusOptions.includes(status) || !["paid", "unpaid", "unknown"].includes(rewardKind)) reject("Invalid marketplace program metadata.");
  if (!Array.isArray(rewards) || rewards.length > 100 || (rewardKind !== "paid" && rewards.length)) reject("Invalid reward schedule.");
  const url = officialUrl(string(input.url, "program URL", true), platform);
  const verifiedAt = string(input.verifiedAt, "verification timestamp", true);
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d\d:\d\d:\d\d(?:\.\d{3})?Z)?$/.test(verifiedAt) ||
      !Number.isFinite(Date.parse(verifiedAt)) || Date.parse(verifiedAt) > now ||
      new Date(verifiedAt).toISOString().slice(0, 10) !== verifiedAt.slice(0, 10)) reject("Invalid verification date.");
  const tiers = new Map();
  for (const entry of rewards.map(tier)) {
    const key = JSON.stringify([entry.currency, entry.label.toLowerCase()]);
    if (tiers.has(key) && JSON.stringify(tiers.get(key)) !== JSON.stringify(entry)) reject("Conflicting amounts for the same reward tier.");
    tiers.set(key, entry);
  }
  return {
    id: createHash("sha256").update(url).digest("hex"), platform, url,
    company: string(input.company, "company", true), name: string(input.name, "program name", true),
    visibility, status, rewardKind, verifiedAt: new Date(verifiedAt).toISOString(),
    rewards: [...tiers.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, entry]) => entry),
    ...Object.fromEntries(listFields.map(key => [key, list(input[key], key)])),
    ...Object.fromEntries(textFields.map(key => [key, string(input[key], key)])),
  };
}

export function stale(program, now = Date.now()) {
  return !Number.isFinite(Date.parse(program.verifiedAt)) || now - Date.parse(program.verifiedAt) >= maxAge;
}

export function mergeSnapshots(existing, raw, replacesDiscovery = false) {
  if (!Array.isArray(raw) || raw.length > 500) reject("Supply an array of at most 500 program snapshots.");
  const programs = new Map(existing.map(item => [item.id, item]));
  const notices = [];
  for (const input of raw) {
    const incoming = snapshot(input);
    const old = programs.get(incoming.id);
    const replaces = replacesDiscovery && old?.importSource === "HackerOne API";
    if (old && !replaces && old.verifiedAt > incoming.verifiedAt) continue;
    const previous = old && Object.fromEntries(Object.keys(incoming).map(key => [key, old[key]]));
    const changes = old ? Object.keys(changedFields).filter(key =>
      JSON.stringify(old[key]) !== JSON.stringify(incoming[key])) : [];
    if (!replaces && old?.verifiedAt === incoming.verifiedAt && JSON.stringify(previous) !== JSON.stringify(incoming)) {
      reject("Conflicting snapshots for the same program and verification date.");
    }
    if (!old || changes.length) {
      notices.push({ id: incoming.id, name: incoming.name, at: incoming.verifiedAt,
        changes: old ? changes.map(key => changedFields[key]) : ["New program"] });
    }
    const { verifiedAt: _verified, ...details } = incoming;
    const edited = !old || Object.keys(details).some(key => JSON.stringify(details[key]) !== JSON.stringify(old[key]));
    programs.set(incoming.id, {
      ...incoming, updatedAt: edited ? new Date().toISOString() : old.updatedAt,
      revision: edited ? randomUUID() : old.revision,
    });
  }
  return { programs: [...programs.values()], notices };
}

export function reviewMarketplaceFinding(program, finding, policy) {
  if (stale(program) || program.status !== "Open") return "Current program policy required";
  const same = (values, value) => values.some(entry => entry.toLowerCase() === value.toLowerCase());
  if (same(program.excludedAssets, finding.asset)) return "Excluded by published scope";
  const hasUnresolvedExclusions = program.excludedAssets.some(value => {
    try {
      const url = new URL(value);
      return !["http:", "https:"].includes(url.protocol) || url.origin !== value;
    } catch {
      return true;
    }
  });
  if (hasUnresolvedExclusions) return "Published exclusions require manual review";
  if (!same(program.authorizedAssets, finding.asset) || !same(program.categories, finding.category)) {
    return "Published asset and category require manual review";
  }
  if (policy !== "Ready for manual report review") return policy;
  return "Potentially eligible finding";
}

export async function discoverHackerOne(username, token, fetchPage = fetch) {
  const endpoint = "https://api.hackerone.com/v1/hackers/programs";
  const programs = [];
  const verifiedAt = new Date().toISOString();
  for (let page = 1; page <= 5; page++) {
    const url = new URL(endpoint);
    url.searchParams.set("page[number]", page);
    url.searchParams.set("page[size]", 100);
    const response = await fetchPage(url, {
      redirect: "error", signal: AbortSignal.timeout(10000),
      headers: { Accept: "application/json", Authorization: `Basic ${Buffer.from(`${username}:${token}`).toString("base64")}` },
    });
    if (!response.ok || !response.body) throw new Error("HackerOne returned an unsuccessful response.");
    const chunks = [];
    let length = 0;
    for await (const chunk of response.body) {
      length += chunk.length;
      if (length > 4 * 1024 * 1024) throw new Error("HackerOne response exceeded the import limit.");
      chunks.push(chunk);
    }
    const { data, links } = JSON.parse(Buffer.concat(chunks));
    if (!Array.isArray(data) || data.length > 100) throw new Error("Unexpected HackerOne response.");
    for (const { attributes: item } of data) {
      if (item?.state !== "public_mode" || !/^[a-z0-9_-]+$/i.test(item.handle || "")) continue;
      programs.push({
        platform: "HackerOne", company: item.name, name: item.name, url: `https://hackerone.com/${item.handle}`,
        status: item.submission_state === "open" ? "Open" : "Unknown",
        rewardKind: item.offers_bounties === false ? "unpaid" : "unknown",
        rules: typeof item.policy === "string" && item.policy.length <= 8000 ? item.policy : "",
        verifiedAt,
      });
    }
    if (!links?.next) return programs;
  }
  return programs;
}
