// Per-program request limiter shared across processes (the CLI and API server may run
// concurrently). Timestamps are persisted; acquire() waits until a slot is free.
import fs from "node:fs";
import path from "node:path";
import { rankrHome } from "../store.js";

function statePath() {
  return path.join(rankrHome(), "ratelimit.json");
}

function load() {
  try { return JSON.parse(fs.readFileSync(statePath(), "utf8")); } catch { return {}; }
}

function save(s) {
  fs.writeFileSync(statePath(), JSON.stringify(s));
}

export async function acquire(key, rps = 1, { maxWaitMs = 60000 } = {}) {
  const gap = 1000 / Math.max(0.01, rps);
  const deadline = Date.now() + maxWaitMs;
  for (;;) {
    const s = load();
    const next = (s[key] || 0) + gap;
    const now = Date.now();
    if (now >= next) {
      s[key] = now;
      save(s);
      return { waitedMs: 0 };
    }
    if (next > deadline) throw new Error(`rate limit for ${key}: next slot in ${Math.ceil(next - now)}ms exceeds max wait`);
    await new Promise((r) => setTimeout(r, next - now));
  }
}
