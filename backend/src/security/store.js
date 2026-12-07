// Persistent local store for the security research engine.
// Plain JSON files under RANKR_HOME (default: <repo>/.rankr). No external DB so the
// engine works offline and the data is easy to inspect, diff, and back up.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const DEFAULT_HOME = path.resolve(fileURLToPath(new URL("../../../.rankr", import.meta.url)));

export function rankrHome() {
  const home = process.env.RANKR_HOME ? path.resolve(process.env.RANKR_HOME) : DEFAULT_HOME;
  fs.mkdirSync(home, { recursive: true });
  return home;
}

function file(name) {
  return path.join(rankrHome(), `${name}.json`);
}

export function readJSON(name, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file(name), "utf8"));
  } catch {
    return fallback;
  }
}

export function writeJSON(name, data) {
  const target = file(name);
  const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, target);
}

export function newId(prefix) {
  return `${prefix}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
}

export function sha1(s) {
  return crypto.createHash("sha1").update(String(s)).digest("hex");
}

// ---------- audit log (append-only JSONL) ----------
export function audit(event, details = {}) {
  const line = JSON.stringify({ ts: new Date().toISOString(), event, ...details });
  fs.appendFileSync(path.join(rankrHome(), "audit.log.jsonl"), line + "\n");
}

export function readAudit(limit = 200) {
  try {
    const lines = fs.readFileSync(path.join(rankrHome(), "audit.log.jsonl"), "utf8").trim().split("\n");
    return lines.slice(-limit).map((l) => JSON.parse(l));
  } catch {
    return [];
  }
}

// ---------- findings ----------
export function listFindings() {
  return readJSON("findings", []);
}

export function getFinding(id) {
  return listFindings().find((f) => f.id === id || f.id === String(id).toUpperCase()) || null;
}

export function saveFindings(findings) {
  writeJSON("findings", findings);
}

export function upsertFindings(newOnes) {
  const all = listFindings();
  const byFp = new Map(all.map((f) => [f.fingerprint, f]));
  const added = [];
  const updated = [];
  for (const f of newOnes) {
    const existing = byFp.get(f.fingerprint);
    if (existing) {
      // Keep identity, triage state, verification and submission state; refresh evidence.
      Object.assign(existing, {
        ...f,
        id: existing.id,
        firstSeen: existing.firstSeen,
        lastSeen: new Date().toISOString(),
        status: existing.status,
        verification: existing.verification || f.verification,
        submission: existing.submission,
        triage: existing.triage,
        timesSeen: (existing.timesSeen || 1) + 1,
      });
      updated.push(existing);
    } else {
      const rec = { ...f, id: newId("RF"), firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), timesSeen: 1 };
      all.push(rec);
      byFp.set(rec.fingerprint, rec);
      added.push(rec);
    }
  }
  saveFindings(all);
  return { added, updated };
}

export function updateFinding(id, patch) {
  const all = listFindings();
  const f = all.find((x) => x.id === id);
  if (!f) return null;
  Object.assign(f, patch, { lastModified: new Date().toISOString() });
  saveFindings(all);
  return f;
}

// ---------- scan history ----------
export function recordScan(scan) {
  const scans = readJSON("scans", []);
  scans.push(scan);
  writeJSON("scans", scans.slice(-500));
}

export function listScans() {
  return readJSON("scans", []);
}

// ---------- simple disk cache with TTL ----------
export function cacheGet(key, ttlMs) {
  const dir = path.join(rankrHome(), "cache");
  try {
    const p = path.join(dir, sha1(key) + ".json");
    const st = fs.statSync(p);
    if (Date.now() - st.mtimeMs > ttlMs) return undefined;
    return JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    return undefined;
  }
}

export function cacheSet(key, value) {
  const dir = path.join(rankrHome(), "cache");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, sha1(key) + ".json"), JSON.stringify(value));
}
