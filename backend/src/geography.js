import { request as http } from "node:http";
import { request as https } from "node:https";
import { Resolver } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

export const states = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC".split(" ");
const blocked = new BlockList();
for (const [address, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3],
]) blocked.addSubnet(address, bits);

export const host = value => new URL(value).hostname.toLowerCase().replace(/^www\./, "");
const normalize = value => String(value || "").normalize("NFKC").trim().toLowerCase().replace(/\s+/g, " ");
const zip5 = value => /^\d{5}(?:-\d{4})?$/.test(String(value)) ? String(value).slice(0, 5) : "";
const keyFor = address => JSON.stringify([address.street, address.city, address.state, address.zip].map(normalize));
export const candidateKey = (url, scope) => JSON.stringify([host(url), normalize(scope.city), scope.state, scope.mode, scope.radius, scope.center]);

export function scopedEmail(email, site) {
  const domain = /^[^@\s]+@([a-z0-9.-]+)$/i.exec(String(email))?.[1]?.toLowerCase();
  const website = host(site);
  return domain && (domain === website || domain.endsWith(`.${website}`)) ? email : "";
}

function point(latitude, longitude) {
  return Number.isFinite(latitude) && Math.abs(latitude) <= 90 &&
    Number.isFinite(longitude) && Math.abs(longitude) <= 180;
}

export function milesBetween(from, to) {
  const rad = degrees => degrees * Math.PI / 180;
  const a = Math.sin(rad(to.latitude - from.latitude) / 2) ** 2 +
    Math.cos(rad(from.latitude)) * Math.cos(rad(to.latitude)) *
    Math.sin(rad(to.longitude - from.longitude) / 2) ** 2;
  return 3958.7613 * 2 * Math.asin(Math.sqrt(Math.min(1, a)));
}

export function scopeFor({ city, state, boundary = "city", radius, centerLatitude, centerLongitude }) {
  const scope = { city: String(city || "").trim(), state: String(state || "").trim().toUpperCase(), mode: boundary };
  if (!states.includes(scope.state) || (boundary !== "state" && !scope.city) ||
      !["city", "radius", "state"].includes(boundary)) {
    throw new Error("Choose a valid state and supply a city for exact-city or radius searches.");
  }
  const reference = normalize(scope.city) === "charleston" && scope.state === "SC" ? [32.7765, -79.9311] : [];
  if (boundary === "city" && reference.length) scope.center = { latitude: reference[0], longitude: reference[1] };
  if (boundary === "radius") {
    scope.radius = Number(radius);
    const coordinate = (value, fallback) => value == null || String(value).trim() === "" ? fallback : Number(value);
    scope.center = { latitude: coordinate(centerLatitude, reference[0]), longitude: coordinate(centerLongitude, reference[1]) };
    if (!(scope.radius > 0 && scope.radius <= 250) || !point(scope.center.latitude, scope.center.longitude)) {
      throw new Error("Choose a radius from 0 to 250 miles and enter valid center coordinates.");
    }
  }
  return scope;
}

export function addressesFromHtml(html, source) {
  const addresses = [];
  function walk(node, depth = 0) {
    if (!node || typeof node !== "object" || depth > 16) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    const type = [node["@type"]].flat().map(value => String(value).split("/").pop());
    if (type.some(value => ["LocalBusiness", "Organization", "Dentist", "MedicalBusiness", "Physician",
      "ProfessionalService", "HomeAndConstructionBusiness", "Store", "PostalAddress"].includes(value))) {
      for (const item of [node.address || node].flat()) {
        if (!item || typeof item !== "object") continue;
        const string = value => typeof value === "string" ? value.trim().slice(0, 200) : "";
        const address = { street: string(item.streetAddress), city: string(item.addressLocality),
          state: string(item.addressRegion).toUpperCase(), zip: string(item.postalCode), source };
        const country = normalize(item.addressCountry?.name || item.addressCountry);
        if (country && !["us", "usa", "united states", "united states of america"].includes(country)) continue;
        if (address.street && address.city && states.includes(address.state)) addresses.push(address);
      }
    }
    for (const key of ["@graph", "mainEntity", "location", "department", "subOrganization"]) walk(node[key], depth + 1);
  }
  for (const script of html.matchAll(/<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script\s*>/gi)) {
    try { walk(JSON.parse(script[1])); } catch {}
  }
  return addresses;
}

async function readPage(url, expectedHost, redirects = 0) {
  if (!["http:", "https:"].includes(url.protocol) || url.port || url.username || url.password ||
      isIP(url.hostname) || host(url) !== expectedHost || redirects > 2) return null;
  const ips = await new Resolver({ timeout: 1500, tries: 1 }).resolve4(url.hostname);
  if (!ips.length || ips.some(ip => blocked.check(ip))) return null;
  const request = url.protocol === "https:" ? https : http;
  const response = await new Promise((resolve, reject) => {
    const req = request(url, {
      agent: false, family: 4, autoSelectFamily: false, signal: AbortSignal.timeout(4500),
      headers: { Accept: "text/html" },
      lookup: (_name, _options, callback) => callback(null, ips[0], 4),
    }, resolve);
    req.on("error", reject);
    req.end();
  });
  if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
    response.destroy();
    return readPage(new URL(response.headers.location, url), expectedHost, redirects + 1);
  }
  if (response.statusCode !== 200 || !/^text\/html\b/i.test(response.headers["content-type"] || "")) {
    response.destroy();
    return null;
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response) {
    size += chunk.length;
    if (size > 512 * 1024) return null;
    chunks.push(chunk);
  }
  return { url, html: Buffer.concat(chunks).toString("utf8") };
}

export async function readBusinessAddresses(site) {
  const url = new URL(site);
  const expectedHost = host(url);
  const origin = new URL("/", url);
  const pages = await Promise.all([...new Set([String(url), String(origin)])].map(value =>
    readPage(new URL(value), expectedHost).catch(() => null)));
  const contactLinks = new Set();
  for (const page of pages.filter(Boolean)) {
    const links = page.html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi);
    for (const link of links) {
      try {
        const target = new URL(link[1], page.url);
        if (host(target) === expectedHost && /\/(contact(?:-us)?|locations?|offices?)(?:[/.]|$)/i.test(target.pathname)) {
          target.hash = "";
          contactLinks.add(String(target));
        }
      } catch {}
    }
  }
  const extra = await Promise.all([...contactLinks].slice(0, 2).map(value =>
    readPage(new URL(value), expectedHost).catch(() => null)));
  return [...pages, ...extra].filter(Boolean).flatMap(page => addressesFromHtml(page.html, String(page.url)));
}

export function censusResult(match) {
  const parts = match.addressComponents || {};
  const place = match.geographies?.["Incorporated Places"]?.[0]?.BASENAME ||
    match.geographies?.["Census Designated Places"]?.[0]?.BASENAME || "";
  return { city: parts.city, state: parts.state, zip: zip5(parts.zip), place,
    latitude: match.coordinates?.y, longitude: match.coordinates?.x };
}

export async function geocode(address) {
  const params = new URLSearchParams({ street: address.street, city: address.city, state: address.state,
    zip: address.zip, benchmark: "Public_AR_Current", vintage: "Current_Current", format: "json" });
  const url = `https://geocoding.geo.census.gov/geocoder/geographies/address?${params}`;
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(5500) });
  if (!response.ok) return [];
  return ((await response.json()).result?.addressMatches || []).map(censusResult);
}

export async function verifyLocation(addresses, scope, lookup = geocode) {
  const unique = [...new Map(addresses.map(address => [keyFor(address), address])).values()];
  if (!unique.length || unique.length > 5) return { status: "Unverified location" };
  const results = [];
  for (const address of unique) {
    if (address.state !== scope.state) {
      results.push({ status: "Outside search area" });
      continue;
    }
    const matches = await lookup(address).catch(() => []);
    if (matches.length !== 1) {
      results.push({ status: "Unverified location" });
      continue;
    }
    const match = matches[0];
    if (address.state !== match.state || normalize(address.city) !== normalize(match.city) ||
        (address.zip && (!zip5(address.zip) || zip5(address.zip) !== match.zip))) {
      results.push({ status: "Conflicting location" });
      continue;
    }
    if (!point(match.latitude, match.longitude) || (scope.mode === "city" && !match.place)) {
      results.push({ status: "Unverified location" });
      continue;
    }
    const distance = scope.center ? milesBetween(scope.center, match) : null;
    const inside = scope.mode === "state" ||
      (scope.mode === "city" && normalize(match.place) === normalize(scope.city)) ||
      (scope.mode === "radius" && distance <= scope.radius);
    results.push({ status: inside ? "Verified match" : "Outside search area", address: {
      ...address, city: match.place || match.city, postalCity: match.city, zip: match.zip,
      latitude: match.latitude, longitude: match.longitude,
    }, distance });
  }
  if (results.some(item => item.status === "Conflicting location")) return { status: "Conflicting location" };
  const accepted = results.filter(item => item.status === "Verified match").sort((a, b) => a.distance - b.distance)[0];
  return accepted || results.find(item => item.status === "Unverified location") || results[0];
}

export async function auditVerified(candidate, verify, audit) {
  const location = await verify(candidate);
  if (location.status !== "Verified match") return { ...candidate, location };
  return { ...candidate, location, audit: await audit(candidate.url) };
}
