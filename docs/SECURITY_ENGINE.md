# RANKR Security Research Engine

An integrated, evidence-driven security research platform built on top of Rankr. It
identifies, ranks, documents and **safely validates** potential vulnerabilities in source
code and WordPress components, correlates them with public vulnerability intelligence, and
prepares responsible-disclosure reports for **authorized** bug-bounty work.

> **Scope and ethics.** RANKR performs active testing only inside its own isolated lab or
> against targets that an operator has explicitly imported and authorized as in-scope for a
> bug-bounty program. It never submits reports automatically, never treats public
> reachability as permission, and never classifies an AI suspicion as a confirmed finding.

---

## Install & run

```bash
cd backend
npm install
npx playwright install chromium        # for the existing Rankr audit features
chmod +x bin/rankr.js
./bin/rankr.js --help                  # or: npm link  →  rankr --help
```

Optional external scanners make detection deeper (RANKR works without them and reports any
that are missing as *skipped*, never as "no findings"):

```bash
pipx install semgrep bandit                               # SAST + Python
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
go install github.com/zricethezav/gitleaks/v8@latest
go install github.com/securego/gosec/v2/cmd/gosec@latest
gem install brakeman
# CodeQL: download the bundle from github.com/github/codeql-action/releases, set CODEQL_BIN
docker                                                    # required for the lab
```

Check what's available:

```bash
rankr security tools
```

### Environment / API keys (all optional)

| Variable | Used for |
|---|---|
| `NVD_API_KEY` | higher NVD rate limits |
| `GITHUB_TOKEN` | GitHub Security Advisory package/severity search (CVE/GHSA lookups fall back to OSV) |
| `WPSCAN_API_TOKEN` | WPScan API (free tier is **non-commercial, 25 req/day**; commercial use needs a paid licence) |
| `WORDFENCE_API_KEY` | Wordfence Intelligence feed (free key; attribution required) |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `OLLAMA_HOST` | optional AI triage |
| `RANKR_HOME` | data directory (default `<repo>/.rankr`) |
| `RANKR_OFFLINE=1` | never hit the network (cache-only) |

All data (findings, programs, scans, audit log, caches, fetched WordPress sources) lives
under `RANKR_HOME` as plain JSON.

---

## Commands

```
rankr security scan <path>                       Multi-language SAST + secrets + deps
rankr security dependencies <path>               Vulnerable-dependency scan (lockfiles → OSV)
rankr security wordpress analyze <path|slug>     Deep WordPress plugin/theme/core analysis
rankr security wordpress fetch <plugin|theme> <slug> [ver]
rankr security wordpress diff  <plugin|theme> <slug> <vulnVer> <patchedVer> [--emit-tests]
rankr security cve search <CVE-ID | term>        NVD/CVE.org/OSV/GHSA/KEV/EPSS
rankr security lab start|stop|status             Isolated Docker lab
rankr security lab install-plugin <slug> [ver]
rankr security verify <FINDING-ID> [--url U]     Reproduce in the lab (or in-scope target)
rankr security report <FINDING-ID> [--format md|json|html|sarif] [--out FILE]
rankr security scope list|import|authorize|check|remove|submission
rankr security ai status | ai triage <FINDING-ID>
rankr security findings | dashboard | tools | test
```

The same capabilities are exposed over HTTP under `/api/security/*` (see `src/security/api.js`)
and in the **Security research** tab of the web UI.

---

## 1. Vulnerability intelligence

`rankr security cve search` queries, merges and de-duplicates across:

- **NIST NVD** (CVE API 2.0) — authoritative CVSS, CWE and CPE affected ranges
- **CVE.org** (MITRE CNA records)
- **OSV.dev** — package-level ranges evaluated server-side (so a package+version match is *confirmed*)
- **GitHub Security Advisories** (REST with `GITHUB_TOKEN`, else OSV mirror)
- **CISA KEV** — known-exploited catalogue
- **FIRST EPSS** — exploit-probability score
- **WPScan** and **Wordfence** — WordPress-specific (with their keys)
- **WordPress.org** — plugin/theme versions and core security status

Search by CVE, CWE, software name, package + ecosystem, version, severity and date window.

**Confirmed vs speculative.** When you pass `--version`, every record is labelled:

- **confirmed** — the version falls inside a *published affected range*
- **not-affected** — the version is outside every published range
- **speculative** — a name/keyword match with no structured version data

```bash
rankr security cve search CVE-2022-21661 --version 5.8.2
#  CVE-2022-21661  HIGH  8  EPSS 98%  CONFIRMED
#    ↳ 5.8.2 falls within published affected range >= 5.8, < 5.8.3  [nvd, cve.org, osv]
```

---

## 2. Source-code analysis (SAST)

`rankr security scan <path>` runs a **native intraprocedural taint analyzer** plus every
external tool that's installed, then merges and de-duplicates results (independent tool
agreement raises confidence).

- **Languages:** Python, JavaScript/TypeScript, PHP, Go, Java, C/C++, Ruby, Rust
- **Classes:** SQL injection, XSS, broken access control, auth weaknesses, command
  injection, path traversal, SSRF, insecure deserialization, hardcoded credentials,
  cryptographic weaknesses, race conditions (TOCTOU), vulnerable dependencies, and business
  logic (client-trusted price/quantity, mass assignment).
- **Engines:** the native analyzer, custom **Semgrep** taint rules
  (`src/security/sast/rules/semgrep/`), **Gitleaks**, **OSV-Scanner**, **Bandit**,
  **gosec**, **Brakeman**, and **CodeQL** (`security-extended` suites when the CLI is present).

The native analyzer tracks user-controlled **sources** to dangerous **sinks**, applying
per-class sanitizers (e.g. a value passed through `esc_html()` is still tainted for SQL but
not for XSS; an `(int)` cast clears string-injection classes), and masks string-literal
contents so a column name inside a SQL string isn't mistaken for a variable.

Custom rules are documented inline; add your own Semgrep YAML to the rules directory or
point `RANKR_SEMGREP_CONFIG` at extra configs.

---

## 3. WordPress research engine

`rankr security wordpress analyze <path|slug>` parses every PHP file with a real AST
(`php-parser`) and builds the **attack surface**:

- `wp_ajax_*` / `wp_ajax_nopriv_*`, `admin_post_*`, REST routes (with `permission_callback`
  resolution), shortcodes, admin pages, and directly-requestable PHP files.
- Each entry point is resolved to its handler (calls followed two levels deep) and checked
  for capability checks, nonce validation, state-changing operations, file-upload
  validation, and shortcode output escaping.
- Detections include **missing authorization**, `is_admin()`-used-as-authorization,
  **missing / ignored nonces** (CSRF), **unrestricted file upload**, and shortcode XSS,
  each annotated with the privilege actually required to reach it.

It fetches public plugin/theme/core source from WordPress.org for local analysis, and
**correlates the installed version with published CVEs** (confirmed vs speculative). New
candidate findings are kept distinct from previously documented CVEs.

### Vulnerable vs patched diffing

```bash
rankr security wordpress diff plugin contact-form-7 5.3.1 5.3.2 --emit-tests
```

Analyzes both releases, identifies findings present in the vulnerable version and gone in
the patched one, locates the security-relevant hunks (added `current_user_can` /
`wp_verify_nonce` / `esc_*` / `prepare` calls), and generates a PHPUnit regression-test
skeleton plus a lab reproduction recipe.

---

## 4. Isolated laboratory

`rankr security lab start` brings up a disposable Docker stack:

- WordPress + MariaDB, OWASP **Juice Shop**, **WebGoat**, and a custom **vulnerable PHP
  fixture** (`src/security/lab/fixtures/vuln-php`) with synthetic data.

**Isolation:** services run on a single bridge network with **IP masquerade disabled** — no
internet or host-LAN egress — and ports are published only on `127.0.0.1`. Containers have
CPU/memory limits, `no-new-privileges`, and disposable volumes. `rankr security lab stop`
removes containers, networks and volumes.

Install a specific plugin version into the lab for reproduction:

```bash
rankr security lab install-plugin woocommerce 7.0.0
```

---

## 5. Controlled verification

`rankr security verify <FINDING-ID>` reproduces a finding with a **benign oracle** (boolean
SQLi authentication probe, XSS reflection check, traversal read of a *synthetic* secret, a
`6*7=42` command-injection echo, an IDOR read, an upload-and-execute check). Active probing
is **only** permitted against:

1. the isolated lab (`127.0.0.1` lab ports), or
2. a target an imported, authorized program puts in scope **with automated testing allowed**.

Anything else is refused. A successful reproduction sets the finding to `verified` and
raises its RANKR score; a failed attempt records `not-reproduced`; an unavailable lab
records `blocked` — never a silent pass.

---

## 6. AI analysis (optional, advisory)

`rankr security ai triage <FINDING-ID>` sends the finding and its surrounding code to
Ollama, Anthropic or OpenAI (operator's choice) for triage: likely true/false positive,
missing checks, compensating controls, impact and remediation.

**AI never confirms a vulnerability.** It can only *lower* confidence (flagging likely false
positives) or add explanation. A finding supported solely by AI is tagged `ai-only` and
**capped at RANKR score 40**.

---

## 7. RANKR Vulnerability Priority Score (RVPS, 0–100)

Nine explained factors (max shown):

| Factor | Max | Basis |
|---|---|---|
| Severity | 25 | CVSS × 2.5 (known score, else class estimate) |
| Confidence | 15 | detector confidence + tool agreement |
| Verification | 15 | lab-verified +15 / partial +8 / **not-reproduced −10** |
| Reachability | 10 | source-to-sink / reachable / imported / unknown |
| Authentication | 10 | unauthenticated → admin-only |
| Impact | 10 | by vulnerability class |
| Affected versions | 5 | confirmed range / present-in-code / speculative |
| Threat intelligence | 5 | CISA KEV / EPSS / has CVE |
| Bug-bounty eligibility | 5 | in scope of an authorized program, non-duplicate |

Caps: false positive → 0; AI-only → ≤40; duplicate → ≤30. Bands: **P1** ≥80, **P2** 60–79,
**P3** 40–59, **P4** 20–39, **P5** <20. Every report shows the full per-factor breakdown
(`rankr security report <ID>`).

---

## 8. Bug-bounty workspace

```bash
rankr security scope import program.json --authorize    # or a HackerOne structured-scope CSV
rankr security scope check https://api.example.com --class sqli --active
rankr security scope submission RF-ABCD1234 submitted --ref https://hackerone.com/reports/123
```

Supports HackerOne, Bugcrowd, Intigriti, YesWeHack, Wordfence and Patchstack program
imports. Enforces in-scope/out-of-scope (out-of-scope always wins), excluded vulnerability
classes, per-program rate limits, authorization gating for active testing, and **duplicate
detection** (exact, near-match by code similarity, and previously-documented CVEs). An
append-only audit log records every scope decision, verification and submission. **RANKR
never submits reports** — submission status is tracked manually.

---

## 9. Reports

`rankr security report <ID> --format md|json|html|sarif [--out file]` produces a
professional report: title, severity & confidence, affected software/version, file and line,
CWE, related CVEs, technical explanation, controlled reproduction steps, laboratory
evidence, security impact, remediation, and the RVPS breakdown. Reports clearly distinguish
**potential new** findings from **previously documented CVEs**. SARIF 2.1.0 output is valid
for CI ingestion.

---

## 10. Testing & acceptance

```bash
rankr security test              # full harness (uses the lab + network)
rankr security test --no-lab --offline
npm test                         # fast offline unit + existing demo tests
```

The harness measures true/false positives, false negatives, precision/recall/F1, duplicate
detection, scope enforcement, scoring behaviour, report rendering (all four formats), and —
against historical WordPress CVEs inside the lab — that **patched versions no longer produce
the confirmed finding** that the vulnerable version does. Every check is reported as
**PASS / FAIL / SKIP / BLOCKED**; a check that cannot run (no Docker, offline) is BLOCKED,
never counted as a pass. Results are measured, never fabricated.

Labeled fixtures live in `src/security/test/fixtures/` (`vuln/`, `patched/`, `clean/`) with
ground truth in `src/security/test/groundtruth.js`.
