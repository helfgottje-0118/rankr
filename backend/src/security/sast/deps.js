// Native dependency inventory + OSV matching. Parses lockfiles/manifests for every
// supported ecosystem, queries OSV in batch, and produces "known-cve" findings with the
// manifest line number. Exact versions (lockfiles, == pins) => confirmed; version ranges
// from loose manifests are resolved to their minimum and marked lower confidence.
import fs from "node:fs";
import path from "node:path";
import { walkFiles } from "./native.js";
import { osv } from "../intel/sources.js";
import { depFinding, fixedVersions } from "./tools.js";

function lineOf(text, needle) {
  const i = text.indexOf(needle);
  return i < 0 ? 1 : text.slice(0, i).split("\n").length;
}

const PARSERS = {
  "package-lock.json": (t) => {
    const j = JSON.parse(t);
    const out = [];
    if (j.packages) {
      for (const [k, v] of Object.entries(j.packages)) if (k && v.version && !v.link) out.push({ name: v.name || k.replace(/^.*node_modules\//, ""), version: v.version, ecosystem: "npm", dev: !!v.dev });
    } else if (j.dependencies) {
      const walk = (deps) => { for (const [n, v] of Object.entries(deps)) { out.push({ name: n, version: v.version, ecosystem: "npm", dev: !!v.dev }); if (v.dependencies) walk(v.dependencies); } };
      walk(j.dependencies);
    }
    return out;
  },
  "yarn.lock": (t) => {
    const out = [];
    const re = /^"?(@?[^@\s"]+)@[^\n]*:\n\s+version "?([^"\n]+)"?/gm;
    let m;
    while ((m = re.exec(t))) out.push({ name: m[1], version: m[2], ecosystem: "npm" });
    return out;
  },
  "package.json": (t) => {
    const j = JSON.parse(t);
    return Object.entries({ ...(j.dependencies || {}) }).map(([n, v]) => ({ name: n, version: String(v).replace(/^[\^~>=<\s]+/, "").split(/\s/)[0], ecosystem: "npm", loose: !/^\d/.test(String(v)) })).filter((d) => /^\d/.test(d.version));
  },
  "composer.lock": (t) => {
    const j = JSON.parse(t);
    return [...(j.packages || []), ...(j["packages-dev"] || []).map((p) => ({ ...p, dev: true }))].map((p) => ({ name: p.name, version: String(p.version).replace(/^v/, ""), ecosystem: "Packagist", dev: !!p.dev }));
  },
  "composer.json": (t) => {
    const j = JSON.parse(t);
    return Object.entries(j.require || {}).filter(([n]) => n.includes("/")).map(([n, v]) => ({ name: n, version: String(v).replace(/^[\^~>=<v\s]+/, "").split(/[\s|,]/)[0], ecosystem: "Packagist", loose: true })).filter((d) => /^\d/.test(d.version));
  },
  "requirements.txt": (t) => t.split("\n").map((l) => l.replace(/#.*/, "").trim()).map((l) => l.match(/^([A-Za-z0-9_.\-\[\]]+)\s*==\s*([\w.\-+!]+)/)).filter(Boolean).map((m) => ({ name: m[1].replace(/\[.*\]/, ""), version: m[2], ecosystem: "PyPI" })),
  "Pipfile.lock": (t) => { const j = JSON.parse(t); return Object.entries({ ...(j.default || {}), ...(j.develop || {}) }).filter(([, v]) => v.version).map(([n, v]) => ({ name: n, version: v.version.replace(/^==/, ""), ecosystem: "PyPI" })); },
  "poetry.lock": (t) => [...t.matchAll(/\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g)].map((m) => ({ name: m[1], version: m[2], ecosystem: "PyPI" })),
  "go.mod": (t) => [...t.matchAll(/^\s*(?:require\s+)?([\w.\-]+\.[\w.\-\/]+)\s+(v[\w.\-+]+)/gm)].map((m) => ({ name: m[1], version: m[2], ecosystem: "Go" })),
  "Gemfile.lock": (t) => { const specs = t.split(/^\s*specs:\s*$/m)[1] || ""; return [...specs.matchAll(/^ {4}([\w.\-]+) \(([\w.\-]+)\)/gm)].map((m) => ({ name: m[1], version: m[2], ecosystem: "RubyGems" })); },
  "Cargo.lock": (t) => [...t.matchAll(/\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g)].map((m) => ({ name: m[1], version: m[2], ecosystem: "crates.io" })),
  "pom.xml": (t) => [...t.matchAll(/<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>\s*<version>([^<$]+)<\/version>/g)].map((m) => ({ name: `${m[1].trim()}:${m[2].trim()}`, version: m[3].trim(), ecosystem: "Maven" })),
};

export function inventory(root) {
  const files = walkFiles(root, { includeVendor: false }).filter((f) => PARSERS[path.basename(f)]);
  // Prefer lockfiles over manifests in the same directory.
  const dirs = new Map();
  for (const f of files) {
    const d = path.dirname(f);
    if (!dirs.has(d)) dirs.set(d, []);
    dirs.get(d).push(f);
  }
  const deps = [];
  for (const [, list] of dirs) {
    const names = list.map((f) => path.basename(f));
    for (const f of list) {
      const b = path.basename(f);
      if (b === "package.json" && (names.includes("package-lock.json") || names.includes("yarn.lock"))) continue;
      if (b === "composer.json" && names.includes("composer.lock")) continue;
      let text;
      try { text = fs.readFileSync(f, "utf8"); } catch { continue; }
      let parsed = [];
      try { parsed = PARSERS[b](text); } catch { continue; }
      for (const p of parsed) deps.push({ ...p, file: path.relative(fs.statSync(root).isFile() ? path.dirname(root) : root, f), line: lineOf(text, `"${p.name}"`) || lineOf(text, p.name) });
    }
  }
  // de-duplicate exact name@version per file
  const seen = new Set();
  return deps.filter((d) => { const k = `${d.file}|${d.ecosystem}|${d.name}|${d.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

export async function scanDependencies(root) {
  const started = Date.now();
  const deps = inventory(root);
  if (!deps.length) return { tool: "rankr-deps", status: "ran", findings: [], dependencies: [], ms: Date.now() - started, note: "no manifests found" };
  let batch;
  try {
    batch = await osv.batch(deps.map((d) => ({ name: d.name, ecosystem: d.ecosystem, version: d.version })));
  } catch (e) {
    return { tool: "rankr-deps", status: "failed", reason: `OSV query failed: ${e.message}`, findings: [], dependencies: deps, ms: Date.now() - started };
  }
  const findings = [];
  const detailCache = new Map();
  for (let i = 0; i < batch.length; i++) {
    const d = deps[i];
    for (const id of batch[i].ids) {
      if (!detailCache.has(id)) {
        try { detailCache.set(id, (await osv.byId(id))[0] || null); } catch { detailCache.set(id, null); }
      }
      const rec = detailCache.get(id);
      const cves = rec ? [rec.id, ...rec.aliases].filter((x) => /^CVE-/.test(x)) : [];
      const fixed = rec ? fixedVersionsFromNorm(rec, d.name) : [];
      const f = depFinding({ tool: "rankr-deps", file: d.file, line: d.line, pkg: d.name, version: d.version, ecosystem: d.ecosystem, vulnId: id, aliases: rec?.aliases || [], cves, summary: rec?.title, score: rec?.cvss?.score ?? sevToScore(rec?.severity), fixed });
      if (d.loose) { f.confidence = "medium"; f.evidence.versionSource = "minimum of a version range in a manifest (no lockfile)"; }
      if (d.dev) f.evidence.devDependency = true;
      findings.push(f);
    }
  }
  return { tool: "rankr-deps", status: "ran", findings, dependencies: deps, ms: Date.now() - started };
}

function sevToScore(s) {
  return { critical: 9.5, high: 7.5, medium: 5.5, low: 2.5 }[s] ?? null;
}

function fixedVersionsFromNorm(rec, name) {
  const out = [];
  for (const a of rec.affected || []) if (!name || a.package === name) for (const r of a.ranges || []) if (r.fixed) out.push(r.fixed);
  return [...new Set(out)];
}

export { fixedVersions };
