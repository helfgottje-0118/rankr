// WordPress plugin/theme security analyzer.
//
// 1. Parses every PHP file with php-parser and builds a map of functions/methods.
// 2. Inventories the attack surface: wp_ajax_* / wp_ajax_nopriv_*, admin_post_*,
//    REST routes (with permission_callback), init/admin_init style hooks, shortcodes,
//    admin menu pages, and directly-requestable PHP files.
// 3. Resolves every callback to its handler body (following calls two levels deep)
//    and checks capability checks, nonce validation, state-changing operations, file
//    upload validation and shortcode output escaping.
// 4. Runs the general SAST engine and attaches entry-point/privilege context to each
//    code finding (which drives the RANKR score).
import fs from "node:fs";
import path from "node:path";
import Engine from "php-parser";
import { walkFiles } from "../sast/native.js";

const parser = new Engine({ parser: { php8: true, suppressErrors: true, extractDoc: false }, ast: { withPositions: true, withSource: false } });

const RE = {
  cap: /\b(current_user_can|user_can|is_super_admin|current_user_can_for_blog)\s*\(/,
  isAdmin: /\bis_admin\s*\(\s*\)/,
  loggedIn: /\bis_user_logged_in\s*\(/,
  nonce: /\b(check_ajax_referer|wp_verify_nonce|check_admin_referer)\s*\(/,
  input: /\$_(GET|POST|REQUEST|FILES|COOKIE)\b|->get_(param|params|json_params|body_params|file_params|query_params)\s*\(|php:\/\/input|\$request\s*\[/,
  files: /\$_FILES\b|->get_file_params\s*\(/,
  fileTypeCheck: /\b(wp_check_filetype_and_ext|wp_check_filetype|getimagesize|exif_imagetype|finfo_file|mime_content_type|wp_handle_upload|wp_handle_sideload|media_handle_upload|media_handle_sideload)\s*\(|in_array\s*\([^)]*(ext|mime|type)|PATHINFO_EXTENSION|preg_match\s*\([^)]*\\\.\(?(jpe?g|png|gif|pdf|csv)/i,
  escape: /\b(esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses|wp_kses_post|intval|absint|htmlspecialchars|sanitize_text_field|number_format)\s*\(/,
};

const STATE_OPS = {
  "option-write": { re: /\b(update_option|add_option|delete_option|update_site_option|delete_site_option)\s*\(/, weight: 3 },
  "user-privilege": { re: /\b(wp_insert_user|wp_update_user|wp_create_user|wp_set_password|wp_delete_user|grant_super_admin|wp_set_auth_cookie|wp_set_current_user)\s*\(|->(set_role|add_cap|add_role)\s*\(|\b(add_role|set_role)\s*\(/, weight: 3 },
  "plugin-management": { re: /\b(activate_plugin|deactivate_plugins|switch_theme|delete_plugins|delete_theme)\s*\(|\b(Plugin_Upgrader|Theme_Upgrader)\b/, weight: 3 },
  "file-write": { re: /\b(file_put_contents|move_uploaded_file|fwrite|unlink|copy|rename|mkdir|rmdir|unzip_file|wp_delete_file)\s*\(|\bZipArchive\b/, weight: 3 },
  "db-write": { re: /\$wpdb->(insert|update|delete|replace|query)\s*\(|\b(wp_insert_post|wp_update_post|wp_delete_post|wp_trash_post|update_post_meta|delete_post_meta|add_post_meta|update_user_meta|delete_user_meta|add_user_meta|wp_set_object_terms|wp_insert_comment|wp_delete_comment|wp_insert_term|wp_delete_term|update_term_meta)\s*\(/, weight: 2 },
  "mail": { re: /\bwp_mail\s*\(/, weight: 1 },
};
const SENSITIVE_READ = /\b(get_option|get_site_option|get_users|get_user_by|get_userdata|get_post_meta|get_user_meta)\s*\(\s*(\$_(GET|POST|REQUEST)|\$\w+\s*\))|\$wpdb->get_(results|row|var|col)\s*\(|\b(readfile|file_get_contents|fpassthru|fopen)\s*\(\s*[^'"\s)]/;

const INIT_HOOKS = new Set(["init", "admin_init", "wp_loaded", "plugins_loaded", "template_redirect", "parse_request", "wp", "after_setup_theme", "setup_theme", "wp_ajax", "wp_head"]);
const UNAUTH_INIT = new Set(["init", "wp_loaded", "plugins_loaded", "template_redirect", "parse_request", "wp", "after_setup_theme", "setup_theme", "admin_init"]);

// Capability -> lowest WordPress role that has it.
const CAP_ROLE = {
  read: "subscriber", edit_posts: "contributor", upload_files: "author", publish_posts: "author", edit_published_posts: "author",
  edit_others_posts: "editor", manage_categories: "editor", moderate_comments: "editor", unfiltered_html: "editor", edit_pages: "editor",
  manage_options: "administrator", activate_plugins: "administrator", install_plugins: "administrator", edit_users: "administrator", create_users: "administrator", delete_users: "administrator", promote_users: "administrator", edit_theme_options: "administrator", update_core: "administrator", edit_plugins: "administrator", list_users: "administrator", manage_network: "administrator", export: "administrator", import: "administrator",
};

// ---------------- AST helpers ----------------
function parse(src, file) {
  try { return parser.parseCode(src, file); } catch { return null; }
}

function walk(node, fn, ctx = { cls: null, fn: null }) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) { for (const n of node) walk(n, fn, ctx); return; }
  if (!node.kind) return;
  let next = ctx;
  if (node.kind === "class" || node.kind === "trait") next = { ...ctx, cls: nameOf(node.name) };
  if (node.kind === "function" || node.kind === "method") next = { ...next, fn: nameOf(node.name) };
  fn(node, next);
  for (const k of Object.keys(node)) {
    if (k === "loc" || k === "kind") continue;
    const v = node[k];
    if (v && typeof v === "object") walk(v, fn, next);
  }
}

function nameOf(n) {
  if (!n) return null;
  if (typeof n === "string") return n;
  return n.name || null;
}

function strValue(n) {
  if (!n) return null;
  if (n.kind === "string") return n.value;
  if (n.kind === "encapsed") return n.value.map((p) => (p.expression?.kind === "string" ? p.expression.value : p.kind === "string" ? p.value : "*")).join("");
  if (n.kind === "bin" && n.type === ".") { const l = strValue(n.left), r = strValue(n.right); return `${l ?? "*"}${r ?? "*"}`; }
  if (n.kind === "magic") return n.raw;
  if (n.kind === "staticlookup" && nameOf(n.offset) === "class") return nameOf(n.what);
  if (n.kind === "name") return n.name;
  return null;
}

function arrayEntries(n) {
  if (!n || n.kind !== "array") return null;
  return n.items.map((it) => (it.kind === "entry" ? { key: strValue(it.key), value: it.value } : { key: null, value: it }));
}

function describeCallback(n, cls) {
  if (!n) return { kind: "unknown" };
  if (n.kind === "string") {
    const v = n.value;
    if (v.includes("::")) { const [c, m] = v.split("::"); return { kind: "method", cls: c, name: m }; }
    return { kind: "function", name: v };
  }
  if (n.kind === "closure" || n.kind === "arrowfunc") return { kind: "closure", node: n };
  if (n.kind === "array" && n.items.length === 2) {
    const [a, b] = n.items.map((it) => (it.kind === "entry" ? it.value : it));
    const m = strValue(b);
    let c = null;
    if (a.kind === "variable" && a.name === "this") c = cls;
    else if (a.kind === "new") c = nameOf(a.what);
    else c = strValue(a);
    if (c === "__CLASS__" || c === "self" || c === "static") c = cls;
    if (m) return { kind: "method", cls: c || cls, name: m };
  }
  if (n.kind === "variable") return { kind: "variable", name: n.name };
  return { kind: "unknown" };
}

// ---------------- component metadata ----------------
export function detectComponent(root) {
  const meta = { type: "unknown", slug: path.basename(root), name: null, version: null, stableTag: null, requiresWp: null, textDomain: null, mainFile: null };
  const style = path.join(root, "style.css");
  if (fs.existsSync(style)) {
    const head = fs.readFileSync(style, "utf8").slice(0, 8192);
    if (/Theme Name:/i.test(head)) {
      meta.type = "theme";
      meta.name = head.match(/Theme Name:\s*(.+)/i)?.[1].trim();
      meta.version = head.match(/^\s*\*?\s*Version:\s*([\w.\-]+)/im)?.[1];
      meta.textDomain = head.match(/Text Domain:\s*([\w-]+)/i)?.[1];
      meta.mainFile = "style.css";
    }
  }
  if (meta.type === "unknown") {
    for (const f of fs.readdirSync(root).filter((x) => x.endsWith(".php"))) {
      const head = fs.readFileSync(path.join(root, f), "utf8").slice(0, 8192);
      if (/Plugin Name:/i.test(head)) {
        meta.type = "plugin";
        meta.name = head.match(/Plugin Name:\s*(.+)/i)?.[1].trim();
        meta.version = head.match(/^\s*\*?\s*Version:\s*([\w.\-]+)/im)?.[1];
        meta.textDomain = head.match(/Text Domain:\s*([\w-]+)/i)?.[1];
        meta.mainFile = f;
        break;
      }
    }
  }
  if (fs.existsSync(path.join(root, "wp-includes", "version.php"))) {
    meta.type = "core";
    meta.slug = "wordpress";
    meta.name = "WordPress";
    meta.version = fs.readFileSync(path.join(root, "wp-includes", "version.php"), "utf8").match(/\$wp_version\s*=\s*'([^']+)'/)?.[1];
  }
  const readme = ["readme.txt", "README.txt"].map((f) => path.join(root, f)).find((f) => fs.existsSync(f));
  if (readme) {
    const t = fs.readFileSync(readme, "utf8").slice(0, 8192);
    meta.stableTag = t.match(/Stable tag:\s*([\w.\-]+)/i)?.[1];
    meta.requiresWp = t.match(/Requires at least:\s*([\w.\-]+)/i)?.[1];
  }
  // Prefer a slug that matches the text domain when the directory is versioned (slug-1.2.3).
  const dirSlug = path.basename(root).replace(/[-.]\d+(\.\d+)*$/, "");
  meta.slug = meta.type === "core" ? "wordpress" : meta.textDomain && dirSlug !== meta.textDomain && /\d/.test(path.basename(root)) ? meta.textDomain : dirSlug;
  return meta;
}

// ---------------- index ----------------
export function buildIndex(root) {
  const files = walkFiles(root).filter((f) => /\.(php|inc)$/i.test(f));
  const index = { root, functions: new Map(), methods: new Map(), hooks: [], directFiles: [], sources: new Map(), parseErrors: 0 };
  for (const file of files) {
    let src;
    try { src = fs.readFileSync(file, "utf8"); } catch { continue; }
    if (src.length > 2_000_000) continue;
    const rel = path.relative(root, file);
    index.sources.set(rel, src);
    const ast = parse(src, rel);
    if (!ast) { index.parseErrors++; continue; }
    const head = src.slice(0, 4000);
    const guarded = /defined\s*\(\s*['"](ABSPATH|WPINC|WP_UNINSTALL_PLUGIN)['"]\s*\)|\bexit\b.*ABSPATH|class_exists\s*\(/.test(head);
    let topLevelInput = false;
    walk(ast, (node, ctx) => {
      if (node.kind === "function" && !ctx.cls) {
        index.functions.set(nameOf(node.name).toLowerCase(), { name: nameOf(node.name), file: rel, start: node.loc.start.line, end: node.loc.end.line, src: src.slice(node.loc.start.offset, node.loc.end.offset), cls: null });
      }
      if (node.kind === "method") {
        const key = `${(ctx.cls || "").toLowerCase()}::${nameOf(node.name).toLowerCase()}`;
        index.methods.set(key, { name: nameOf(node.name), file: rel, start: node.loc.start.line, end: node.loc.end.line, src: src.slice(node.loc.start.offset, node.loc.end.offset), cls: ctx.cls });
      }
      if (node.kind === "call") {
        const callee = nameOf(node.what)?.toLowerCase();
        if (!callee) return;
        const line = node.loc.start.line;
        const regSrc = src.slice(node.loc.start.offset, node.loc.end.offset);
        if (callee === "add_action" || callee === "add_filter") {
          const hook = strValue(node.arguments[0]);
          if (!hook) return;
          index.hooks.push({ registrar: callee, hook, callback: describeCallback(node.arguments[1], ctx.cls), file: rel, line, cls: ctx.cls, regSrc, closureSrc: closureSrc(node.arguments[1], src) });
        } else if (callee === "add_shortcode") {
          index.hooks.push({ registrar: callee, hook: `shortcode:${strValue(node.arguments[0]) || "*"}`, callback: describeCallback(node.arguments[1], ctx.cls), file: rel, line, cls: ctx.cls, regSrc, closureSrc: closureSrc(node.arguments[1], src) });
        } else if (callee === "register_rest_route") {
          const ns = strValue(node.arguments[0]) || "*";
          const route = strValue(node.arguments[1]) || "*";
          const entries = arrayEntries(node.arguments[2]) || [];
          const endpoints = entries.length && entries.every((e) => e.key === null && e.value.kind === "array") ? entries.map((e) => arrayEntries(e.value)) : [entries];
          for (const ep of endpoints) {
            const get = (k) => ep.find((e) => e.key === k)?.value;
            const pc = get("permission_callback");
            index.hooks.push({
              registrar: "register_rest_route", hook: `rest:${ns}${route}`, methods: methodsOf(get("methods")),
              callback: describeCallback(get("callback"), ctx.cls), closureSrc: closureSrc(get("callback"), src),
              permission: pc ? describeCallback(pc, ctx.cls) : { kind: "missing" }, permissionSrc: closureSrc(pc, src), permissionLiteral: pc ? strValue(pc) : null,
              file: rel, line, cls: ctx.cls, regSrc,
            });
          }
        } else if (/^add_(menu|submenu|options|management|theme|users|dashboard|plugins|posts|pages|media|comments)_page$/.test(callee)) {
          const capIdx = callee === "add_submenu_page" ? 3 : callee === "add_menu_page" ? 2 : 2;
          const cbIdx = callee === "add_submenu_page" ? 5 : callee === "add_menu_page" ? 4 : 4;
          index.hooks.push({ registrar: callee, hook: `admin-page:${strValue(node.arguments[callee === "add_submenu_page" ? 4 : 3]) || "*"}`, capability: strValue(node.arguments[capIdx]), callback: describeCallback(node.arguments[cbIdx], ctx.cls), closureSrc: closureSrc(node.arguments[cbIdx], src), file: rel, line, cls: ctx.cls, regSrc });
        }
      }
      if (!ctx.fn && !ctx.cls && node.kind === "offsetlookup" && node.what?.kind === "variable" && ["_GET", "_POST", "_REQUEST", "_FILES", "_COOKIE"].includes(node.what.name)) topLevelInput = true;
    });
    if (!guarded && topLevelInput) index.directFiles.push({ file: rel, reason: "reads request input at top level without an ABSPATH guard (directly requestable)" });
  }
  return index;
}

function methodsOf(n) {
  if (!n) return ["GET"];
  const s = strValue(n);
  if (s) return s.split(/[,|\s]+/).filter(Boolean).map((x) => x.toUpperCase());
  if (n.kind === "staticlookup") { const c = nameOf(n.offset) || ""; return { READABLE: ["GET"], CREATABLE: ["POST"], EDITABLE: ["POST", "PUT", "PATCH"], DELETABLE: ["DELETE"], ALLMETHODS: ["GET", "POST", "PUT", "PATCH", "DELETE"] }[c] || [c]; }
  if (n.kind === "array") return n.items.map((i) => strValue(i.kind === "entry" ? i.value : i)).filter(Boolean).map((x) => x.toUpperCase());
  return ["*"];
}

function closureSrc(n, src) {
  if (n && (n.kind === "closure" || n.kind === "arrowfunc")) return { src: src.slice(n.loc.start.offset, n.loc.end.offset), start: n.loc.start.line, end: n.loc.end.line };
  return null;
}

function resolve(index, cb, hook) {
  if (!cb) return null;
  if (cb.kind === "closure" && hook.closureSrc) return { name: "{closure}", file: hook.file, start: hook.closureSrc.start, end: hook.closureSrc.end, src: hook.closureSrc.src, cls: hook.cls };
  if (cb.kind === "function") return index.functions.get(String(cb.name).toLowerCase()) || null;
  if (cb.kind === "method") {
    const direct = index.methods.get(`${String(cb.cls || "").toLowerCase()}::${String(cb.name).toLowerCase()}`);
    if (direct) return direct;
    // Fallback: unique method name anywhere (namespaces / parent classes).
    const cands = [...index.methods.values()].filter((m) => m.name.toLowerCase() === String(cb.name).toLowerCase());
    return cands.length === 1 ? cands[0] : cands.find((m) => m.file === hook.file) || null;
  }
  return null;
}

// Collect handler body + the bodies of plugin functions it calls (depth-limited).
function expand(index, handler, depth = 2) {
  const parts = [{ ...handler, depth: 0 }];
  const seen = new Set([`${handler.file}:${handler.start}`]);
  let frontier = [handler];
  for (let d = 1; d <= depth; d++) {
    const next = [];
    for (const h of frontier) {
      for (const m of h.src.matchAll(/(?:\$this->|self::|static::|\$\w+->)?\b([A-Za-z_]\w*)\s*\(/g)) {
        const name = m[1].toLowerCase();
        let target = null;
        if (/^(\$this->|self::|static::)/.test(m[0]) && h.cls) target = index.methods.get(`${h.cls.toLowerCase()}::${name}`);
        if (!target && !m[0].includes("->")) target = index.functions.get(name);
        if (!target && m[0].includes("->")) { const c = [...index.methods.values()].filter((x) => x.name.toLowerCase() === name); if (c.length === 1) target = c[0]; }
        if (!target) continue;
        const k = `${target.file}:${target.start}`;
        if (seen.has(k)) continue;
        seen.add(k);
        parts.push({ ...target, depth: d });
        next.push(target);
      }
    }
    frontier = next;
  }
  return parts;
}

function lineOf(text, re, baseLine) {
  const m = text.match(re);
  if (!m) return null;
  return baseLine + text.slice(0, m.index).split("\n").length - 1;
}

function capabilityRole(src) {
  const m = src.match(/current_user_can\s*\(\s*['"]([\w-]+)['"]/);
  if (!m) return null;
  return CAP_ROLE[m[1]] || (/manage|install|activate|delete_users|edit_users|promote/.test(m[1]) ? "administrator" : "authenticated");
}

// ---------------- entry-point classification ----------------
function classify(hook) {
  const h = hook.hook;
  if (hook.registrar === "register_rest_route") return { type: "rest", auth: null };
  if (h.startsWith("shortcode:")) return { type: "shortcode", auth: "contributor" };
  if (h.startsWith("admin-page:")) return { type: "admin-page", auth: CAP_ROLE[hook.capability] || (hook.capability ? "administrator" : "administrator") };
  if (/^wp_ajax_nopriv_/.test(h)) return { type: "ajax-nopriv", auth: "none", action: h.replace(/^wp_ajax_nopriv_/, "") };
  if (/^wp_ajax_/.test(h)) return { type: "ajax", auth: "subscriber", action: h.replace(/^wp_ajax_/, "") };
  if (/^admin_post_nopriv_/.test(h)) return { type: "admin-post-nopriv", auth: "none", action: h.replace(/^admin_post_nopriv_/, "") };
  if (/^admin_post_/.test(h)) return { type: "admin-post", auth: "subscriber", action: h.replace(/^admin_post_/, "") };
  if (UNAUTH_INIT.has(h)) return { type: "init-hook", auth: "none" };
  return null;
}

// ---------------- the analysis ----------------
export function analyzeWordPress(root) {
  const component = detectComponent(root);
  const index = buildIndex(root);
  const surface = [];
  const findings = [];
  const handlerRanges = [];

  for (const hook of index.hooks) {
    const cls = classify(hook);
    if (!cls) continue;
    const handler = resolve(index, hook.callback, hook);
    const entry = { hook: hook.hook, type: cls.type, file: hook.file, line: hook.line, callback: handler ? `${handler.cls ? handler.cls + "::" : ""}${handler.name}` : `${hook.callback.kind}:${hook.callback.name || "?"}`, resolved: !!handler, methods: hook.methods, action: cls.action };
    let auth = cls.auth;
    let permSrc = "";
    if (cls.type === "rest") {
      if (hook.permission.kind === "missing") { auth = "none"; entry.permission = "missing (defaults to public)"; }
      else if (hook.permissionLiteral === "__return_true") { auth = "none"; entry.permission = "__return_true"; }
      else {
        const ph = resolve(index, hook.permission, { ...hook, closureSrc: hook.permissionSrc });
        permSrc = ph ? expand(index, ph, 1).map((p) => p.src).join("\n") : "";
        if (!ph) { auth = "unknown"; entry.permission = "unresolved callback"; }
        else if (RE.cap.test(permSrc)) { auth = capabilityRole(permSrc) || "authenticated"; entry.permission = "capability check"; }
        else if (RE.loggedIn.test(permSrc)) { auth = "subscriber"; entry.permission = "is_user_logged_in only"; }
        else if (/return\s+true\s*;/.test(permSrc) && !/return\s+false|WP_Error/.test(permSrc)) { auth = "none"; entry.permission = "always true"; }
        else { auth = "unknown"; entry.permission = "custom logic"; }
      }
    }
    entry.auth = auth;
    surface.push(entry);
    if (!handler) continue;

    const parts = expand(index, handler);
    const body = parts.map((p) => p.src).join("\n");
    for (const p of parts) handlerRanges.push({ file: p.file, start: p.start, end: p.end, auth, hook: hook.hook, type: cls.type, depth: p.depth });
    const hasCap = RE.cap.test(body) || (cls.type === "rest" && RE.cap.test(permSrc));
    const capRole = capabilityRole(body);
    const hasNonce = RE.nonce.test(body);
    const usesInput = RE.input.test(body);
    const ops = Object.entries(STATE_OPS).filter(([, v]) => v.re.test(body)).map(([k]) => k);
    const directOps = Object.entries(STATE_OPS).filter(([, v]) => v.re.test(handler.src)).map(([k]) => k);
    const sensitiveRead = SENSITIVE_READ.test(body) && usesInput;
    const isAdminOnly = RE.isAdmin.test(body) && !hasCap;
    const effectiveAuth = hasCap ? capRole || "authenticated" : auth;
    entry.checks = { capability: hasCap, nonce: hasNonce, readsInput: usesInput, stateChanges: ops, sensitiveRead };
    entry.effectiveAuth = effectiveAuth;
    const opLine = (ops.length ? lineOf(handler.src, STATE_OPS[ops[0]].re, handler.start) : null) || handler.start;
    const base = {
      tool: "rankr-wordpress", language: "php", file: handler.file, line: opLine, endLine: handler.end,
      snippet: hook.regSrc.replace(/\s+/g, " ").slice(0, 200),
      entrypoint: { hook: hook.hook, type: cls.type, registeredAt: `${hook.file}:${hook.line}`, handler: entry.callback, handlerAt: `${handler.file}:${handler.start}`, methods: hook.methods, action: cls.action },
      evidence: { handlerChecks: entry.checks, permission: entry.permission },
      reachability: "reachable",
    };
    const critOps = ops.filter((o) => STATE_OPS[o].weight >= 3);
    const sevFor = (lvl) => {
      if (lvl === "none") return critOps.length ? "critical" : ops.length || sensitiveRead ? "high" : "medium";
      if (lvl === "subscriber") return critOps.length ? "high" : "medium";
      return "medium";
    };

    // --- missing authorisation ---
    const unauthLike = ["none", "subscriber", "contributor"].includes(auth) && cls.type !== "shortcode" && cls.type !== "admin-page";
    if (unauthLike && !hasCap && (ops.length || sensitiveRead) && (cls.type !== "init-hook" || usesInput)) {
      const who = auth === "none" ? "unauthenticated visitors" : "any logged-in user (subscriber)";
      findings.push({
        ...base,
        ruleId: `rankr.wp.missing-authorization.${cls.type}`,
        title: `Missing authorization on ${entry.type === "rest" ? "REST route " + hook.hook.slice(5) : cls.action ? `${cls.type.startsWith("ajax") ? "AJAX" : "admin-post"} action "${cls.action}"` : `${hook.hook} hook`}`,
        category: "access-control", cwe: "CWE-862", severity: sevFor(auth),
        confidence: isAdminOnly ? "medium" : directOps.length && usesInput ? "high" : "medium",
        authRequired: auth === "none" ? "none" : "subscriber",
        message: `${entry.callback} is reachable by ${who} and performs ${ops.join(", ") || "sensitive reads"} without a current_user_can() capability check${hasNonce ? " (a nonce is checked, but nonces are not authorization and are often exposed to low-privileged users)" : ""}${isAdminOnly ? "; is_admin() is used, which only tells whether an admin page is being requested — it is true for admin-ajax.php requests" : ""}.`,
        remediation: "Add an explicit current_user_can('<capability>') check (and a nonce check) at the top of the handler; for REST routes implement a permission_callback that checks capabilities.",
      });
    } else if (!hasNonce && ops.length && ["ajax", "admin-post", "ajax-nopriv", "admin-post-nopriv"].includes(cls.type) && hasCap) {
      // --- CSRF on privileged state change ---
      findings.push({
        ...base,
        ruleId: `rankr.wp.missing-nonce.${cls.type}`,
        title: `Cross-site request forgery in "${cls.action}" (no nonce check)`,
        category: "csrf", cwe: "CWE-352", severity: critOps.length ? "high" : "medium", confidence: "medium",
        authRequired: "none",
        message: `${entry.callback} performs ${ops.join(", ")} with a capability check but without check_ajax_referer()/wp_verify_nonce(); an attacker can make a logged-in ${capRole || "privileged user"} perform the action by visiting a malicious page.`,
        remediation: "Verify a nonce with check_ajax_referer()/check_admin_referer() before performing state changes.",
      });
    }
    if (isAdminOnly && (ops.length || usesInput)) {
      findings.push({
        ...base, ruleId: "rankr.wp.is-admin-as-authorization", title: "is_admin() used as an authorization check", category: "access-control", cwe: "CWE-863",
        severity: auth === "none" ? "high" : "medium", confidence: "medium", authRequired: auth,
        line: lineOf(handler.src, RE.isAdmin, handler.start) || handler.start,
        message: "is_admin() returns true for any request to wp-admin/admin-ajax.php, including unauthenticated ones; it is not a permission check.",
        remediation: "Replace is_admin() with current_user_can('<capability>').",
      });
    }
    // --- ignored nonce result ---
    for (const p of parts) {
      const m = p.src.match(/^\s*(wp_verify_nonce\s*\([^;]*\)|check_ajax_referer\s*\([^;]*,\s*false\s*\))\s*;/m);
      if (m) findings.push({ ...base, ruleId: "rankr.wp.nonce-result-ignored", title: "Nonce verification result ignored", category: "csrf", cwe: "CWE-352", severity: "medium", confidence: "high", authRequired: auth, file: p.file, line: lineOf(p.src, /^\s*(wp_verify_nonce|check_ajax_referer)/m, p.start), snippet: m[0].trim(), message: "The nonce is verified but the return value is not checked, so requests with an invalid nonce still proceed.", remediation: "if ( ! wp_verify_nonce( ... ) ) { wp_die( ... ); } — or call check_ajax_referer() with $die = true." });
    }
    // --- unrestricted upload ---
    if (RE.files.test(body) && /\b(move_uploaded_file|file_put_contents|copy|rename)\s*\(/.test(body) && !RE.fileTypeCheck.test(body)) {
      findings.push({
        ...base, ruleId: "rankr.wp.unrestricted-file-upload", title: `Unrestricted file upload in ${entry.callback}`, category: "file-upload", cwe: "CWE-434",
        severity: effectiveAuth === "none" || effectiveAuth === "subscriber" ? "critical" : "high", confidence: "medium", authRequired: effectiveAuth,
        line: lineOf(body.includes("move_uploaded_file") ? handler.src : handler.src, /move_uploaded_file|file_put_contents|copy\s*\(|rename\s*\(/, handler.start) || handler.start,
        message: "An uploaded file is written to disk without file-type validation (wp_check_filetype_and_ext / extension allow-list); uploading a .php file can lead to remote code execution.",
        remediation: "Use wp_handle_upload() with a restrictive 'mimes' list, validate with wp_check_filetype_and_ext(), and store uploads outside executable paths.",
      });
    }
    // --- REST route explicitly public & state-changing handled above; note public read-only routes ---
    // --- shortcode output escaping ---
    if (cls.type === "shortcode") {
      for (const p of parts) {
        const lines = p.src.split("\n");
        lines.forEach((ln, i) => {
          if (/\b(return|echo|print)\b|\.=/.test(ln) && /\$(atts|attr|attrs|attributes|a|args|params)\s*\[/.test(ln) && !RE.escape.test(ln)) {
            findings.push({ ...base, ruleId: "rankr.wp.shortcode-unescaped-attribute", title: `Stored XSS via shortcode attribute (${hook.hook.slice(10)})`, category: "xss", cwe: "CWE-79", severity: "medium", confidence: "medium", authRequired: "contributor", file: p.file, line: p.start + i, snippet: ln.trim().slice(0, 200), message: "A shortcode attribute is written into the page without escaping; contributors can embed the shortcode in a post to store JavaScript that runs for administrators.", remediation: "Escape attribute values with esc_attr()/esc_html()/esc_url() at output." });
          }
        });
      }
    }
  }

  for (const d of index.directFiles) surface.push({ hook: "direct-file", type: "direct-file", file: d.file, line: 1, auth: "none", note: d.reason });

  return { component, surface, findings, handlerRanges, index: { functions: index.functions.size, methods: index.methods.size, hooks: index.hooks.length, phpFiles: index.sources.size, parseErrors: index.parseErrors }, directFiles: index.directFiles };
}

// Attach entry-point/privilege context to generic SAST findings inside handlers.
export function contextualize(findings, wp) {
  for (const f of findings) {
    if (f.tool === "rankr-wordpress" || f.category === "vulnerable-dependency") continue;
    const ranges = wp.handlerRanges.filter((r) => r.file === f.file && f.line >= r.start && f.line <= r.end).sort((a, b) => ({ none: 0, subscriber: 1, contributor: 2 }[a.auth] ?? 5) - ({ none: 0, subscriber: 1, contributor: 2 }[b.auth] ?? 5));
    if (ranges.length) {
      const r = ranges[0];
      f.authRequired = r.auth || "unknown";
      f.entrypoint = { hook: r.hook, type: r.type };
      if (f.reachability !== "source-to-sink") f.reachability = "reachable";
      continue;
    }
    const direct = wp.directFiles.find((d) => d.file === f.file);
    if (direct) { f.authRequired = "none"; f.entrypoint = { hook: "direct-file", type: "direct-file" }; }
  }
  return findings;
}
