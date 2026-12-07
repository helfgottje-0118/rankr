// RANKR native static analyzer.
//
// Approach: per file, strip comments, join multi-line statements, then walk statements
// in order while tracking which variables carry user-controlled data and for which
// vulnerability classes (a variable passed through esc_html() is still tainted for SQL,
// but not for XSS). Taint resets at function boundaries (intraprocedural). Sinks fire
// only when tainted data reaches the relevant argument, with string-literal contents
// masked so that a column name inside a SQL literal is not mistaken for a variable.
import fs from "node:fs";
import path from "node:path";
import { LANGS, ALL_CATS, languageOf } from "./languages.js";
import { rulesFor } from "./rules/index.js";

const MAX_FILE_BYTES = 1_500_000;
export const SKIP_DIRS = new Set(["node_modules", ".git", "vendor", "dist", "build", "target", "__pycache__", ".venv", "venv", "env", ".tox", ".next", "coverage", ".idea", ".rankr", "bower_components", ".svn", "Pods"]);

export function walkFiles(root, { includeVendor = false, maxFiles = 20000 } = {}) {
  const out = [];
  const stat = fs.statSync(root);
  if (stat.isFile()) return [root];
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) && !(includeVendor && e.name === "vendor")) continue;
        stack.push(p);
      } else if (e.isFile()) out.push(p);
    }
  }
  return out.sort();
}

// ---------- lexical helpers ----------
function stripBlockComments(src, lang) {
  // Replace /* ... */ (and Python docstrings, Ruby =begin) with blank lines, preserving line count.
  const blank = (m) => m.replace(/[^\n]/g, " ");
  let s = src;
  if (lang !== "python" && lang !== "ruby") s = s.replace(/\/\*[\s\S]*?\*\//g, blank);
  if (lang === "python") s = s.replace(/^\s*("""|''')[\s\S]*?\1/gm, blank);
  if (lang === "ruby") s = s.replace(/^=begin[\s\S]*?^=end/gm, blank);
  if (lang === "php") s = s.replace(/\?>[\s\S]*?<\?(php|=)?/g, (m) => {
    // inline HTML between PHP tags: keep <?= echo tags intact by blanking only HTML text
    return m.replace(/[^\n]/g, " ").replace(/ {2}$/, m.endsWith("<?=") ? "<?=" : "  ");
  });
  return s;
}

function stripLineComment(line, def) {
  // Only strip when the comment marker is outside a string literal.
  let q = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === "\\") { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === "`") { q = c; continue; }
    if (def.lc === "#" && c === "#" && line[i + 1] !== "{" && line[i + 1] !== "[") return line.slice(0, i);
    if (def.lc === "//" && c === "/" && line[i + 1] === "/" && line[i - 1] !== ":") return line.slice(0, i);
    if (def.lc === "php" && ((c === "/" && line[i + 1] === "/" && line[i - 1] !== ":") || (c === "#" && line[i + 1] !== "["))) return line.slice(0, i);
  }
  return line;
}

const LC = { python: "#", ruby: "#", php: "php" };

// Blank out string-literal contents except interpolation segments that can carry variables.
export function maskLiterals(text, lang) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c !== '"' && c !== "'" && c !== "`") { out += c; continue; }
    const prefix = text.slice(Math.max(0, i - 2), i);
    const fstr = lang === "python" && /(^|[^A-Za-z_])[fF][rR]?$|[rR][fF]$/.test(prefix);
    const interp = (lang === "php" && c === '"') || (lang === "ruby" && c === '"') || ((lang === "javascript" || lang === "typescript") && c === "`") || fstr || (lang === "rust" && false);
    out += c;
    let j = i + 1;
    for (; j < text.length; j++) {
      const d = text[j];
      if (d === "\\") { out += "  "; j++; continue; }
      if (d === c) break;
      if (interp) {
        if (lang === "php" && d === "$") { const m = text.slice(j).match(/^\$[A-Za-z_]\w*(\[[^\]]*\]|->\w+)?/); if (m) { out += m[0]; j += m[0].length - 1; continue; } }
        if (lang === "php" && d === "{" && text[j + 1] === "$") { const end = text.indexOf("}", j); if (end > 0) { out += text.slice(j, end + 1); j = end; continue; } }
        if ((fstr && d === "{") || ((lang === "javascript" || lang === "typescript") && d === "$" && text[j + 1] === "{") || (lang === "ruby" && d === "#" && text[j + 1] === "{")) {
          let depth = 0, k = j;
          for (; k < text.length; k++) { if (text[k] === "{") depth++; else if (text[k] === "}") { depth--; if (!depth) break; } }
          out += text.slice(j, k + 1); j = k; continue;
        }
      }
      out += d === "\n" ? "\n" : " ";
    }
    if (j < text.length) out += c;
    i = j;
  }
  return out;
}

function balanceDelta(line) {
  let d = 0, q = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) { if (c === "\\") { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === "`") { q = c; continue; }
    if (c === "(" || c === "[") d++;
    else if (c === ")" || c === "]") d--;
  }
  return d;
}

function buildStatements(lines) {
  const stmts = [];
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].trim()) continue;
    let text = lines[i];
    let depth = balanceDelta(lines[i]);
    let j = i;
    // Join continuation lines of an unbalanced call, but never swallow a block body
    // (a line ending in "{" opens a function/closure whose statements we analyse one by one).
    while (depth > 0 && j + 1 < lines.length && j - i < 12 && !/[{:]\s*$/.test(lines[j].replace(/=>\s*\{\s*$/, "{"))) {
      j++;
      text += " " + lines[j].trim();
      depth += balanceDelta(lines[j]);
    }
    stmts.push({ line: i + 1, endLine: j + 1, text });
    i = j;
  }
  return stmts;
}

// Remove sanitizer calls (with their balanced argument list) and numeric casts from an expression.
function stripSanitized(expr, san) {
  if (!san || san.source === "$^") return expr;
  const re = new RegExp(san.source, "g");
  let out = expr;
  for (let guard = 0; guard < 20; guard++) {
    re.lastIndex = 0;
    const m = re.exec(out);
    if (!m) break;
    let end = m.index + m[0].length;
    if (out[end - 1] === "(") {
      let depth = 1;
      while (end < out.length && depth) { if (out[end] === "(") depth++; else if (out[end] === ")") depth--; end++; }
    } else if (/\)\s*$/.test(m[0])) {
      // cast like (int)$x
      const v = out.slice(end).match(/^\s*\$?[\w$]+(\[[^\]]*\])*/);
      if (v) end += v[0].length;
    } else {
      // something like ->prepare without parens handled above; textContent etc.
    }
    out = out.slice(0, m.index) + " __SANITIZED__ " + out.slice(end);
  }
  return out;
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function varRegex(name) {
  return new RegExp(`(?<![\\w$])${escapeRe(name)}(?![\\w])`);
}

function firstArgument(text, fromIndex, mode) {
  const open = text.indexOf("(", fromIndex);
  if (open < 0) return text.slice(fromIndex);
  let depth = 0, q = null, args = [], start = open + 1;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === "\\") { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === "`") { q = c; continue; }
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { depth--; if (depth === 0) { args.push(text.slice(start, i)); break; } }
    else if (c === "," && depth === 1) { args.push(text.slice(start, i)); start = i + 1; }
  }
  if (!args.length) return text.slice(open + 1);
  if (mode === "firstNonCtx" && args.length > 1 && /^\s*(ctx|context|c\.Request\.Context\(\)|r\.Context\(\))\s*$/.test(args[0])) return args[1];
  return args[0];
}

// ---------- taint core ----------
function exprTaint(expr, def, tainted, lang) {
  // Returns Map(category -> {direct, via, depth}) for categories the expression carries.
  const result = new Map();
  const masked = maskLiterals(expr, lang);
  for (const cat of ALL_CATS) {
    let e = stripSanitized(expr, def.sanitizers.numeric);
    e = stripSanitized(e, def.sanitizers[cat]);
    const m = stripSanitized(stripSanitized(masked, def.sanitizers.numeric), def.sanitizers[cat]);
    const src = def.sources.find((s) => s.test(e));
    if (src) { result.set(cat, { direct: true, via: e.match(src)[0], depth: 0 }); continue; }
    for (const [name, t] of tainted) {
      if (!t.cats.has(cat)) continue;
      if (varRegex(name).test(m)) { result.set(cat, { direct: false, via: name, depth: t.depth + 1, origin: t.origin }); break; }
    }
  }
  return result;
}

function analyzeText(src, lang, relFile) {
  const def = LANGS[lang];
  if (!def) return [];
  const rules = rulesFor(lang);
  const lcMode = LC[lang] || "//";
  const rawLines = src.split(/\r?\n/);
  const noBlock = stripBlockComments(src, lang).split(/\r?\n/);
  const lines = noBlock.map((l) => stripLineComment(l, { lc: lcMode }));
  const stmts = buildStatements(lines);
  const findings = [];
  const seen = new Set();
  let tainted = new Map(); // var -> {cats:Set, depth, origin, line}

  const emit = (r, st, extra) => {
    const key = `${r.id}:${st.line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      ruleId: `rankr.${r.id}`,
      tool: "rankr",
      title: r.title,
      category: r.category,
      cwe: r.cwe,
      severity: r.severity,
      confidence: extra.confidence || r.confidence,
      language: lang,
      file: relFile,
      line: st.line,
      endLine: st.endLine,
      snippet: rawLines.slice(st.line - 1, Math.min(st.endLine, st.line + 2)).map((l) => l.trim()).join(" ").slice(0, 240),
      message: r.message,
      remediation: r.fix,
      evidence: extra.evidence || {},
    });
  };

  for (let si = 0; si < stmts.length; si++) {
    const st = stmts[si];
    const text = st.text;
    if (def.funcStart.test(text)) tainted = new Map();

    // ---- propagate taint through assignments ----
    const apply = (name, rhs, op) => {
      const t = exprTaint(rhs, def, tainted, lang);
      if (t.size) {
        const first = [...t.values()][0];
        const prev = op !== "=" && op !== ":=" ? tainted.get(name) : null;
        const cats = new Set([...t.keys(), ...(prev ? prev.cats : [])]);
        tainted.set(name, { cats, depth: first.depth, origin: first.direct ? first.via : first.origin || first.via, line: st.line });
      } else if (op === "=" || op === ":=") tainted.delete(name);
    };
    if (def.destructure) {
      const d = text.match(def.destructure);
      if (d) for (const n of d[1].split(",").map((x) => x.split(":").pop().trim().replace(/=.*$/, "").trim()).filter(Boolean)) apply(n, d[2], "=");
    }
    const a = text.match(def.assign);
    if (a && !/^\s*(if|while|for|return|elif|else|case)\b/.test(text)) apply(a[1], a[3], a[2]);
    if (lang === "go") {
      // multi-assign: a, b := expr
      const ma = text.match(/^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)\s*:?=\s*(.+)$/);
      if (ma) for (const n of ma[1].split(",").map((s) => s.trim())) if (n !== "_" && n !== "err") apply(n, ma[2], "=");
    }
    if (def.outParam) {
      const o = text.match(def.outParam);
      if (o) { const n = o.slice(1).find(Boolean); if (n) tainted.set(n, { cats: new Set(ALL_CATS), depth: 0, origin: o[0], line: st.line }); }
    }
    if (def.propagate) {
      const p = text.match(def.propagate);
      if (p) { const rest = text.slice(p.index + p[0].length); const t = exprTaint(rest, def, tainted, lang); if (t.size) tainted.set(p[1], { cats: new Set(t.keys()), depth: 1, origin: [...t.values()][0].via, line: st.line }); }
    }
    if (lang === "php" && /foreach\s*\(/.test(text)) {
      const f = text.match(/foreach\s*\(\s*(.+?)\s+as\s+(?:(\$\w+)\s*=>\s*)?(\$\w+)/);
      if (f) { const t = exprTaint(f[1], def, tainted, lang); if (t.size) for (const n of [f[2], f[3]].filter(Boolean)) tainted.set(n, { cats: new Set(t.keys()), depth: 1, origin: f[1], line: st.line }); }
    }
    if (lang === "python" && /^\s*for\s+/.test(text)) {
      const f = text.match(/^\s*for\s+([\w, ]+?)\s+in\s+(.+):/);
      if (f) { const t = exprTaint(f[2], def, tainted, lang); if (t.size) for (const n of f[1].split(",").map((s) => s.trim())) tainted.set(n, { cats: new Set(t.keys()), depth: 1, origin: f[2], line: st.line }); }
    }

    // ---- rules ----
    for (const r of rules) {
      const sm = text.match(r.sink);
      if (!sm) continue;
      if (r.exclude && r.exclude.test(text)) continue;
      if (r.contextAbsent) {
        const [lo, hi] = r.contextWindow || [-5, 5];
        const ctx = lines.slice(Math.max(0, st.line - 1 + lo), Math.min(lines.length, st.endLine + hi)).join("\n");
        if (r.contextAbsent.test(ctx)) continue;
      }
      if (r.followedBy) {
        const win = lines.slice(st.line, Math.min(lines.length, st.endLine + (r.followWindow || 5))).join("\n");
        if (!r.followedBy.test(win)) continue;
      }
      if (!r.taint) {
        emit(r, st, { evidence: { pattern: sm[0].slice(0, 120) } });
        continue;
      }
      let region;
      if (r.argMode === "first" || r.argMode === "firstNonCtx") region = firstArgument(text, sm.index + Math.max(0, sm[0].length - 1), r.argMode);
      else if (r.argMode === "formatOnly") region = sm[0].replace(/^[^(]*\(\s*/, "");
      else region = text.slice(sm.index);
      const cat = r.category === "access-control" || r.category === "memory-safety" ? null : r.category;
      let reg = stripSanitized(region, def.sanitizers.numeric);
      if (cat && def.sanitizers[cat]) reg = stripSanitized(reg, def.sanitizers[cat]);
      const masked = maskLiterals(reg, lang);
      const src = def.sources.find((s) => s.test(reg));
      if (src) {
        emit(r, st, { confidence: r.confidence === "low" ? "low" : "high", evidence: { source: reg.match(src)[0], sink: sm[0].trim(), flow: "direct" } });
        continue;
      }
      if (r.needsSourceDirect) continue;
      for (const [name, t] of tainted) {
        if (cat && !t.cats.has(cat)) continue;
        if (varRegex(name).test(masked)) {
          const conf = r.confidence === "low" ? "low" : t.depth <= 1 ? "high" : "medium";
          emit(r, st, { confidence: conf, evidence: { source: t.origin, sourceLine: t.line, via: name, sink: sm[0].trim(), flow: `${t.origin} → ${name} (line ${t.line}) → ${sm[0].trim()}` } });
          break;
        }
      }
    }
  }
  return findings;
}

export function analyzeFile(file, root) {
  const lang = languageOf(file);
  if (!lang) return { lang: null, findings: [] };
  let src;
  try {
    const st = fs.statSync(file);
    if (st.size > MAX_FILE_BYTES) return { lang, findings: [], skipped: "too large" };
    src = fs.readFileSync(file, "utf8");
  } catch {
    return { lang, findings: [], skipped: "unreadable" };
  }
  const lines = src.split("\n");
  if (lines.length < 5 && src.length > 5000) return { lang, findings: [], skipped: "minified" };
  if (/\.min\.(js|css)$/.test(file)) return { lang, findings: [], skipped: "minified" };
  const rel = path.relative(root, file) || path.basename(file);
  return { lang, findings: analyzeText(src, lang, rel) };
}

export function analyzeSource(src, lang, rel = "inline") {
  return analyzeText(src, lang, rel);
}

export function runNative(root, opts = {}) {
  const started = Date.now();
  const base = fs.statSync(root).isFile() ? path.dirname(root) : root;
  const files = walkFiles(root, opts);
  const findings = [];
  const languages = {};
  let analyzed = 0;
  for (const f of files) {
    const r = analyzeFile(f, base);
    if (!r.lang) continue;
    languages[r.lang] = (languages[r.lang] || 0) + 1;
    analyzed++;
    findings.push(...r.findings);
  }
  return { tool: "rankr", status: "ran", findings, filesAnalyzed: analyzed, languages, ms: Date.now() - started };
}
