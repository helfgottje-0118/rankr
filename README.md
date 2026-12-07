# Rankr

Website auditor + US-wide local-business lead hunter. Renders any site in a real
browser twice (desktop + mobile), scores it 0–100, finds the business owner, and
drafts outreach pitched at exactly what's wrong with their site.

The premise: a bad website is a sales lead. A dentist whose site is broken on
mobile, serves over plain HTTP, and has no contact form is a dentist who needs
you — and Rankr finds them, proves it, and writes the email.

---

## Quick start

If you already have a Rankr checkout, open Terminal in it and switch to `main`.

```sh
git switch main && git pull --ff-only origin main
```

For a fresh checkout, use this block instead.

```sh
git clone https://github.com/helfgottje-0118/rankr.git &&
  cd rankr
```

Run this block from the Rankr checkout. It installs dependencies, builds the
frontend, and starts a single server on port 3002.

```sh
rankr_root="$(git rev-parse --show-toplevel)" &&
  cd "$rankr_root/frontend" &&
  npm ci &&
  npm run build &&
  cd "$rankr_root/backend" &&
  npm ci &&
  npx playwright install chromium &&
  export RANKR_BOUNTY_TOKEN="$(openssl rand -hex 32)" &&
  printf '%s\n' "$RANKR_BOUNTY_TOKEN" &&
  RANKR_BIND_HOST=127.0.0.1 npm start
```

Open [Rankr on port 3002](http://127.0.0.1:3002). Use the printed token for
the Bug Bounty tab and keep it private. Leave the Terminal running while
you use Rankr. Press Control-C to stop the server.

### Requirements

- Node 18+ (developed on 26.8.1)
- Playwright's Chromium — `npx playwright install chromium`

---

## What it does

### Score a single site

Enter any URL. Rankr loads it in headless Chromium, then:

1. Renders at **1440×900 desktop**, screenshots it
2. Re-renders the same page at **390×844 mobile**, screenshots it
3. Runs an in-page script (`inpage.js`) to extract viewport meta, tap target
   sizes, fixed/sticky bars, horizontal overflow, CTA presence, hero copy,
   image counts, font and framework fingerprints, popups, social links
4. Collects CMS and PHP fingerprints, security headers, WordPress endpoint
   observations, and potential PHP advisories
5. Scores seven categories, then combines them into one 0–100 number

### Review security findings

Open **Audit a site**, or open a lead's audit from **Find leads**. Both Fast
View and Full Audit show **Security** and **Vulnerability Verification &
Docker Lab**. Screenshots are optional for reviewing security evidence.

- **Security** shows the platform, CMS, PHP detection, and the evidence behind
  each result. Public headers can advertise a PHP version. WordPress alone
  indicates likely PHP with an unknown version. PHP support status reflects
  the upstream release branch.
- **Investigate Finding** expands the advisory evidence, prerequisites, and
  remediation. **Check CVE Applicability** opens the advisory and records the
  review time in the current browser. The curated Site Audit rule currently
  covers CVE-2024-4577. A matching banner leaves target verification unverified.
- **Export Validation Report** downloads a JSON record of the audit evidence
  and advisory review. The audit checks Docker CLI and daemon availability.
  Container lifecycle controls and audit-linked reproduction are unavailable.
  The standalone [PHP 8 negative control](lab/php-negative-control/README.md)
  checks secure runtime behavior in isolation.

Build with `npm --prefix frontend run build` and run the backend tests with
`npm --prefix backend test`. See the quick start above for dependency
installation, Chromium, and server startup.

### The score

Seven sub-scores, each 0–100:

| Category | Weight | Looks at |
|---|---|---|
| Design | 0.18 | Layout, visual polish, image quality |
| Mobile | 0.22 | Viewport meta, tap targets, overflow, fixed bars |
| UX | 0.22 | Navigation depth, CTA presence, friction |
| Performance | 0.08 | Asset weight, request count, render blocking |
| Trust | 0.05 | Contact info, social proof, business details |
| Conversion | 0.10 | Forms, phone/email visibility, popups |
| Security | 0.15 | HTTPS, headers, CMS exposure, CVEs |

The weighted score alone flatters weak sites, so the final number is
deliberately harsher:

```
problemScore = (weighted × 0.7) + severity + findingPressure
finalScore   = 100 - problemScore
```

`severity` adds up to 40 points on top, driven by the mobile and UX sub-scores —
a site that renders fine on a laptop and falls apart on a phone gets punished
hard. That's the whole point: most small businesses have a desktop-only site
and don't know it.

Verdicts: **Prime lead** (0–29), **Needs work** (30–59), **Good site** (60–79),
**Excellent site** (80+), **Unreachable**.

A `confidenceScore` (40–100) reports how much signal the crawl actually got.
A site that timed out early and returned no findings is not a clean bill of
health — it's an incomplete read, and the score says so.

### Hunt for leads

Pick a trade, a city, and a state — or paste a list (`dentist, plumber`,
`charleston, columbia`, `sc` or `*` for all states). Rankr:

- Expands the trade into synonyms (`roofing` → roofer, roof repair, roofing
  contractor, …)
- Runs the resulting queries across Google, DuckDuckGo, Bing, and Brave
  in parallel
- Dedupes by hostname, drops directories and social links
- Audits each surviving site concurrently (up to 10 at once)
- Sorts worst-first, because worst sites are the leads

Results are filterable and exportable as CSV, with a one-click push into a CRM.

### Owner lookup and outreach

For a chosen lead, `contact.js` reads the site's own pages for a person — not
just an address — pulling emails and phone numbers, discarding role addresses
(`info@`, `contact@`) and registrar privacy proxies, and matching names against
page titles to guess who the owner is. WHOIS fills in registrant details when
the site doesn't publish them.

`message.js` drafts outreach from the audit's observed findings and offers
three wording variants. Security observations describe the controls seen
during the audit.

---

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Liveness check |
| `POST` | `/api/audit` | Audit one URL, returns full JSON + screenshots |
| `GET` | `/api/audit/docker-status` | Check Docker CLI and daemon availability |
| `POST` | `/api/render` | Screenshots only (desktop + mobile), no scoring |
| `POST` | `/api/search` | Single query across all engines |
| `POST` | `/api/hunt` | Full pipeline: query → search → audit → scored leads |
| `POST` | `/api/leads` | Generate synthetic outreach leads from an audit |
| `POST` | `/api/owner` | Find a human owner at a domain |
| `POST` | `/api/message` | Draft a personalized outreach message |
| `GET` | `/api/crm/status` | Check whether the CRM is reachable |
| `POST` | `/api/crm/push` | Push a lead to the CRM as company + contact |
| `POST` | `/api/crm/ignore` | Log a lead as junk in the CRM's Ignored tab |

```bash
curl -X POST localhost:3002/api/audit \
  -H 'content-type: application/json' \
  -d '{"url":"example.com"}'
```

The hunt endpoint takes `{ what, city, state, count, engine }` where each of
`what`/`city`/`state` accepts a comma-separated list and `"*"` means "all".

---

## CRM integration

Optional. Rankr pushes leads to a local CRM on `http://localhost:3001`
(`/api/companies`, `/api/contacts`, `/api/ignored`), with its UI on
`http://localhost:5173`. Point it elsewhere with a `crmUrl` field in the
request body.

CRM state in the UI — added and ignored domains — lives in `localStorage`, so it
survives reloads but is per-browser.

---

## Demo: the vulnerable site

The backend serves a deliberately broken WordPress-looking business site so you
can exercise the scanner without touching anyone else's website.

| URL | What it demonstrates |
|---|---|
| `/demo/` | Landing page for the demo |
| `/demo/hacked.html` | What the compromised site looks like afterward |
| `/demo/hackplay.html` | Step-by-step walkthrough of the attack chain |
| `/readme.html` | WP version disclosure (`5.8.3`) |
| `/wp-login.php` | Login with no rate limiting, no 2FA |
| `/xmlrpc.php` | Open XML-RPC, `system.multicall` amplification, pingback |
| `/wp-json/wp/v2/users` | Unauthenticated user enumeration |
| `/wp-content/debug.log` | PHP fatal errors leaking absolute server paths |

The mock login accepts `admin` / `letmein123`. It grants a fake session cookie
and nothing else — there is no real WordPress behind it, no shell, no file
system access. It's a scanner target, not a working exploit.

Audit it against yourself:

```bash
curl -X POST localhost:3002/api/audit -H 'content-type: application/json' \
  -d '{"url":"http://localhost:3002/demo/hacked.html"}'
```

---

## Project layout

```
backend/
  src/
    index.js     Express app, all routes, the hunt pipeline, demo site
    audit.js     Playwright crawl, in-page analysis, scoring, and evidence collection
    site-security.js  Passive PHP detection and curated advisory matching
    inpage.js    Script injected into the page to collect DOM signals
    search.js    Multi-engine search (Google, DDG, Bing, Brave) + result filtering
    contact.js   Owner/email/phone extraction, WHOIS
    message.js   Outreach message drafting
    leads.js     Synthetic lead generation with per-category pain points
    cves.js      WordPress CVE table and version matching
  dbg-uitest.mjs Debug harness for the in-page script
frontend/
  src/
    App.jsx             Both tabs, all panels, CSV export, CRM actions
    components/
      ScoreGauge.jsx    SVG radial score gauge
demo/            Insecure WordPress fixture + writeup
```

---

## Notes and limits

- **Scraping.** Search results are parsed by HTML selector. Engines change their
  markup regularly; expect breakage. There is no API key and no rate limiting
  beyond concurrency caps.
- **Owner lookup is a guess.** It reads what the site publishes. If nobody is
  listed, you get nothing. Names and roles are inferred, not verified — don't
  put a wrong name in an email.
- **Scores are opinionated, not a standard.** The weights and the severity
  penalty are tuned to find weak small-business sites. They are not a
  Lighthouse score and shouldn't be presented to a client as one.
- **Advisory matches are leads for review.** Verify the installed runtime, vendor
  patches, and configuration before deciding whether an advisory applies.
- **Playwright's Chromium is shared and reused** across audits via a cached
  browser instance, with a fresh context per request.

---

## Intended use

Auditing and scoring websites, finding business contact details, and writing
outreach. The security features exist to identify sites that need help and to
tell a prospect honestly what they're exposed to.

Don't use this to break into anything, and don't point the scanner at
infrastructure you don't own or have permission to test.

## Rankr V4 Bug Bounty workspace

V4 adds advisory applicability review to the Bug Bounty tab. Each review records the software version and its provenance, the advisory prerequisites, missing evidence, and the target verification status. Markdown, HTML, and JSON finding reports include the investigation.

### Start the workspace

Follow [Quick start](#quick-start) and open [Rankr on port 3002](http://127.0.0.1:3002). Select **Bug Bounty** and enter the token printed by the backend.

For frontend development, run the following in a second Terminal opened
inside your V4 checkout. Keep the backend running on port 3002.

```sh
rankr_root="$(git rev-parse --show-toplevel)" &&
  cd "$rankr_root/frontend" &&
  npm run dev -- --host 127.0.0.1 --strictPort
```

Open [Vite on port 5174](http://127.0.0.1:5174) for live frontend changes.
See [workspace deployment](BOUNTY.md) for the workspace-only configuration.

### Investigate a finding

1. Record the program policy and its exact in-scope origins.
2. Record a finding with its category, evidence, and CVE ID when available.
3. Open the finding and select **Investigate vulnerability**.
4. Enter the software product, version, and evidence source. Use **Header or public marker** for clues such as `X-Powered-By`. Use **Verified runtime inventory** for an attributed runtime record.
5. Select **Check advisory applicability**, review the conclusion and missing evidence, then download the finding report in your preferred format.

The current curated rule covers **CVE-2007-3205**. Verified PHP 8.5.13 inventory yields **Patched or mitigated** because PHP made the `parse_str` result argument mandatory in 8.0. Header-only evidence yields **Insufficient evidence**. Other categories use manual advisory and prerequisite review. [PHP manual](https://www.php.net/manual/en/function.parse-str.php) · [NVD advisory](https://nvd.nist.gov/vuln/detail/CVE-2007-3205)

### Run the PHP Docker negative control

Use Docker Engine with Compose V2 and review the fixture before starting it. From the repository root, run:

```sh
cd lab/php-negative-control
docker pull php:8.5.13-cli
docker compose build
docker compose run --rm --no-deps php-negative-control
```

The test runs without container network access or published ports. A passing JSON record includes `"result":"pass"` and the observed PHP version. The result applies to the fixture runtime. Run `docker compose down --remove-orphans` from the lab directory to clean up remaining Compose resources. See the [lab README](lab/php-negative-control/README.md) for the host-PHP option and isolation details.

### Run the applicability regressions

From the repository root, run `cd backend && node --test test/investigation.mjs`. Run `npm test` from the same directory for the full backend suite, including the legacy browser test, which requires Playwright Chromium.

The latest V4 checkpoint passed the frontend build and 13 of 14 backend tests. Chromium startup was blocked by the development sandbox. The negative control passed on host PHP 8.4.8. The PHP 8.5.13 Docker run remains unverified.

Automatic advisory retrieval, broader curated coverage, and dashboard-managed Docker execution remain open. See the [deployment and coverage notes](BOUNTY.md) for details.

## Geographic lead validation

See [search boundaries, evidence, and diagnostics](GEOGRAPHY.md) for strict location verification and partial website audits in Find leads.
