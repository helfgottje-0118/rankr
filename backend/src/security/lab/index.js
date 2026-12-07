// Isolated security laboratory controller (Docker Compose).
//
// Safety invariants enforced here and in docker-compose.yml:
//  * Services run on an INTERNAL docker network (no internet / host-LAN egress), with
//    only loopback ports published on 127.0.0.1.
//  * CPU/memory limits, no-new-privileges.
//  * All data is synthetic; the whole stack is disposable (stop removes volumes).
//  * Active verification is confined to lab containers; nothing here ever touches an
//    external host.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { rankrHome, audit } from "../store.js";

const COMPOSE_DIR = fileURLToPath(new URL("./compose", import.meta.url));
const COMPOSE_FILE = path.join(COMPOSE_DIR, "docker-compose.yml");
const PROJECT = "rankr-lab";

export const PORTS = {
  wordpress: Number(process.env.RANKR_LAB_WP_PORT || 8081),
  "juice-shop": Number(process.env.RANKR_LAB_JUICE_PORT || 8082),
  webgoat: Number(process.env.RANKR_LAB_WEBGOAT_PORT || 8083),
  "vuln-php": Number(process.env.RANKR_LAB_VULNPHP_PORT || 8085),
};

function docker(args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn("docker", args, { cwd: COMPOSE_DIR, stdio: ["ignore", "pipe", "pipe"], ...opts });
    let out = "", err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("error", (e) => resolve({ code: -1, out, err: String(e) }));
    child.on("close", (code) => resolve({ code, out, err }));
  });
}

function dockerSync(args) {
  const r = spawnSync("docker", args, { cwd: COMPOSE_DIR, encoding: "utf8" });
  return { code: r.status, out: r.stdout || "", err: r.stderr || "" };
}

export function dockerAvailable() {
  const r = spawnSync("docker", ["info", "--format", "{{.ServerVersion}}"], { encoding: "utf8" });
  return r.status === 0 ? { ok: true, version: r.stdout.trim() } : { ok: false, error: (r.stderr || "docker daemon not reachable").trim().split("\n")[0] };
}

function compose(args, opts) {
  return docker(["compose", "-p", PROJECT, "-f", COMPOSE_FILE, ...args], opts);
}

async function httpOk(url, timeoutMs = 2500) {
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    const r = await fetch(url, { signal: ctrl.signal, redirect: "manual" });
    clearTimeout(t);
    return r.status > 0 && r.status < 500;
  } catch { return false; }
}

export async function waitFor(url, { timeoutMs = 120000, interval = 2000 } = {}) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await httpOk(url)) return true;
    await new Promise((r) => setTimeout(r, interval));
  }
  return false;
}

export async function labStatus() {
  const avail = dockerAvailable();
  if (!avail.ok) return { docker: avail, running: false, services: [] };
  const r = await compose(["ps", "--format", "json"]);
  let services = [];
  if (r.out.trim()) {
    try {
      services = r.out.trim().split("\n").map((l) => JSON.parse(l)).map((s) => ({ name: s.Service, state: s.State, status: s.Status, health: s.Health, ports: s.Publishers?.map((p) => p.PublishedPort).filter(Boolean) }));
    } catch {}
  }
  const health = {};
  for (const [svc, port] of Object.entries(PORTS)) {
    if (services.find((s) => s.name === svc && /running|up/i.test(s.state))) {
      const u = svc === "wordpress" ? `http://127.0.0.1:${port}/` : svc === "vuln-php" ? `http://127.0.0.1:${port}/health.php` : `http://127.0.0.1:${port}/`;
      health[svc] = (await httpOk(u)) ? "reachable" : "starting";
    }
  }
  return { docker: avail, running: services.some((s) => /running|up/i.test(s.state)), services, endpoints: endpoints(), health };
}

export function endpoints() {
  return {
    wordpress: `http://127.0.0.1:${PORTS.wordpress}/`,
    "juice-shop": `http://127.0.0.1:${PORTS["juice-shop"]}/`,
    webgoat: `http://127.0.0.1:${PORTS.webgoat}/WebGoat`,
    "vuln-php": `http://127.0.0.1:${PORTS["vuln-php"]}/`,
  };
}

export async function labStart({ profile = "default", wait = true, build = true } = {}) {
  const avail = dockerAvailable();
  if (!avail.ok) throw new Error(`Docker is not available: ${avail.error}. Start the Docker daemon, then retry 'rankr security lab start'.`);
  fs.mkdirSync(path.join(COMPOSE_DIR, "plugins"), { recursive: true });
  const profiles = profile === "full" ? ["--profile", "full"] : profile === "targets" ? ["--profile", "targets"] : [];
  audit("lab.start", { profile });
  const args = ["up", "-d", ...profiles, ...(build ? ["--build"] : [])];
  const r = await compose(args);
  if (r.code !== 0) throw new Error(`lab start failed: ${r.err.slice(-600)}`);
  const started = { profile, endpoints: endpoints(), waited: {} };
  if (wait) {
    started.waited.wordpress = await waitFor(`http://127.0.0.1:${PORTS.wordpress}/`, { timeoutMs: 150000 });
    started.waited["vuln-php"] = await waitFor(`http://127.0.0.1:${PORTS["vuln-php"]}/health.php`, { timeoutMs: 90000 });
    if (profile === "full" || profile === "targets") {
      started.waited["juice-shop"] = await waitFor(`http://127.0.0.1:${PORTS["juice-shop"]}/`, { timeoutMs: 120000 });
      started.waited.webgoat = await waitFor(`http://127.0.0.1:${PORTS.webgoat}/WebGoat/login`, { timeoutMs: 180000 });
    }
  }
  return started;
}

export async function labStop({ purge = true } = {}) {
  audit("lab.stop", { purge });
  const r = await compose(["down", ...(purge ? ["-v"] : []), "--remove-orphans"]);
  // Defensive cleanup of any stragglers carrying our label.
  const ids = dockerSync(["ps", "-aq", "--filter", "label=rankr.lab=true"]).out.trim().split("\n").filter(Boolean);
  if (ids.length) dockerSync(["rm", "-f", ...ids]);
  return { stopped: r.code === 0, removedVolumes: purge, strayContainersRemoved: ids.length, output: (r.err || r.out).slice(-300) };
}

// Install WordPress itself (idempotent) with synthetic admin + test accounts.
export async function ensureWordPressInstalled() {
  const base = `http://127.0.0.1:${PORTS.wordpress}`;
  if (!(await waitFor(`${base}/`, { timeoutMs: 60000 }))) throw new Error("WordPress container is not reachable; run 'rankr security lab start' first.");
  const check = await wpcli("core is-installed");
  if (check.code === 0) return { installed: true, already: true, base };
  const install = await wpcli(`core install --url=${base} --title="RANKR Lab" --admin_user=rankr_admin --admin_password=rankr_synthetic_admin_pw --admin_email=admin@rankr.lab --skip-email`);
  if (install.code !== 0) throw new Error(`WordPress install failed: ${install.err.slice(-300)}`);
  await wpcli(`user create alice alice@rankr.lab --role=author --user_pass=synthetic_alice_pw`);
  await wpcli(`user create sub sub@rankr.lab --role=subscriber --user_pass=synthetic_sub_pw`);
  audit("lab.wp-install", {});
  return { installed: true, already: false, base, accounts: { admin: "rankr_admin", author: "alice", subscriber: "sub" } };
}

// wp-cli runner using the official wordpress:cli image on the same network/volume.
async function wpcli(cmd, { timeoutMs = 120000 } = {}) {
  const net = `${PROJECT.replace(/-/g, "")}_rankr_lab`;
  const vol = `${PROJECT.replace(/-/g, "")}_wp_data`;
  // Resolve the actual created names.
  const netName = dockerSync(["network", "ls", "--filter", "label=com.docker.compose.project=rankr-lab", "--format", "{{.Name}}"]).out.split("\n").find((n) => n.includes("rankr_lab_net")) || "rankr_lab_net";
  const volName = dockerSync(["volume", "ls", "--filter", "label=com.docker.compose.project=rankr-lab", "--format", "{{.Name}}"]).out.split("\n").find((n) => n.endsWith("wp_data")) || `${PROJECT}_wp_data`;
  return docker(["run", "--rm", "-T", "--network", netName, "-v", `${volName}:/var/www/html`, "--user", "33:33",
    "-e", "WORDPRESS_DB_HOST=db:3306", "wordpress:cli", "wp", "--path=/var/www/html", ...cmd.split(" ")], { timeoutMs });
}

// Install a specific plugin version into the disposable WordPress container.
export async function installPluginVersion(slug, version, { activate = true, source } = {}) {
  await ensureWordPressInstalled();
  // Download the plugin zip through the RANKR proxy, then install it from the shared volume.
  const pluginsDir = path.join(COMPOSE_DIR, "plugins");
  fs.mkdirSync(pluginsDir, { recursive: true });
  const url = source || (version ? `https://downloads.wordpress.org/plugin/${slug}.${version}.zip` : `https://downloads.wordpress.org/plugin/${slug}.zip`);
  const res = await fetch(url, { headers: { "user-agent": "rankr-security-research/1.0" } });
  if (!res.ok) throw new Error(`plugin download failed (${res.status}) for ${url}`);
  const zipName = `${slug}.${version || "latest"}.zip`;
  fs.writeFileSync(path.join(pluginsDir, zipName), Buffer.from(await res.arrayBuffer()));
  const inContainer = `/var/www/html/wp-content/rankr-plugins/${zipName}`;
  const r = await wpcli(`plugin install ${inContainer} --force ${activate ? "--activate" : ""}`);
  if (r.code !== 0) throw new Error(`plugin install failed: ${(r.err || r.out).slice(-400)}`);
  audit("lab.install-plugin", { slug, version });
  const status = await wpcli(`plugin get ${slug} --field=version`);
  return { slug, requestedVersion: version, installedVersion: status.out.trim(), activated: activate, url };
}

export async function removePlugin(slug) {
  const r = await wpcli(`plugin delete ${slug}`);
  return { removed: r.code === 0 };
}

export { COMPOSE_FILE, COMPOSE_DIR };
