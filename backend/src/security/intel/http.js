// Shared HTTP helper for intelligence sources: per-host throttling, disk caching,
// timeouts and a consistent error shape. Every source returns
// { source, ok, error?, results } so one failing feed never breaks a search.
import { cacheGet, cacheSet } from "../store.js";

const lastCall = new Map();
// Minimum spacing between requests per host (ms). NVD allows 5 req/30s without a key.
const SPACING = {
  "services.nvd.nist.gov": () => (process.env.NVD_API_KEY ? 700 : 6500),
  "wpscan.com": () => 1000,
};

async function throttle(host) {
  const gap = SPACING[host] ? SPACING[host]() : 150;
  const prev = lastCall.get(host) || 0;
  const wait = prev + gap - Date.now();
  lastCall.set(host, Math.max(Date.now(), prev + gap));
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
}

export async function fetchJSON(url, { method = "GET", headers = {}, body, ttlMs = 6 * 3600e3, timeoutMs = 30000, cache = true } = {}) {
  const key = `${method} ${url} ${body ? JSON.stringify(body) : ""}`;
  if (cache && process.env.RANKR_NO_CACHE !== "1") {
    const hit = cacheGet(key, ttlMs);
    if (hit !== undefined) return hit;
  }
  if (process.env.RANKR_OFFLINE === "1") throw new Error("offline mode (RANKR_OFFLINE=1) and no cached response");
  const host = new URL(url).host;
  await throttle(host);
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method,
      headers: { "user-agent": "rankr-security-research/1.0", accept: "application/json", ...(body ? { "content-type": "application/json" } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
    if (res.status === 404) {
      const v = { __notFound: true };
      if (cache) cacheSet(key, v);
      return v;
    }
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`HTTP ${res.status} from ${host}: ${text.slice(0, 160)}`);
    }
    const json = await res.json();
    if (cache) cacheSet(key, json);
    return json;
  } finally {
    clearTimeout(t);
  }
}

export async function safeSource(source, fn) {
  const started = Date.now();
  try {
    const results = await fn();
    return { source, ok: true, results: results || [], ms: Date.now() - started };
  } catch (err) {
    return { source, ok: false, error: err.name === "AbortError" ? "timeout" : err.message, results: [], ms: Date.now() - started };
  }
}

export function severityFromScore(score) {
  if (score === null || score === undefined || Number.isNaN(Number(score))) return "unknown";
  const s = Number(score);
  if (s >= 9) return "critical";
  if (s >= 7) return "high";
  if (s >= 4) return "medium";
  if (s > 0) return "low";
  return "none";
}
