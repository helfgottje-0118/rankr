# Rankr V3 manual research workspace

This checkpoint adds a separate Bug Bounty tab for recording program rules, assessing supplied evidence, checking CISA KEV membership, and preparing reports. The workspace never connects to program assets. Its only outbound operation fetches a fixed CISA URL over HTTPS with redirects disabled, a timeout, a response size limit, and a one-minute retry budget. The existing website auditing and lead workflows remain available in the default app mode.

## Installation

1. Install the lockfile dependencies with `npm ci` in both `backend/` and `frontend/`.
2. In `backend/`, set `RANKR_BOUNTY_TOKEN` to a random secret of at least 32 characters. One way to generate it is `export RANKR_BOUNTY_TOKEN="$(openssl rand -hex 32)"`.
3. Run `RANKR_BIND_HOST=127.0.0.1 RANKR_BOUNTY_ONLY=1 npm start` from `backend/`. Omit `RANKR_BOUNTY_ONLY` to enable the existing routes in a trusted local environment.
4. Run `npm run dev` from `frontend/` and open `http://localhost:5174`. Select Bug Bounty and enter the token. The UI keeps it in memory until you lock the workspace, switch tabs, or reload.

For deployment, build the frontend with `npm run build`, serve the resulting `frontend/dist/` on HTTPS, and reverse-proxy same-origin `/api/bounty/` requests to the loopback backend. Use `RANKR_BOUNTY_ONLY=1` for the workspace service. Keep the secret in the service environment, disable request-header logging, and run one backend process per data directory. Use a private volume for `RANKR_BOUNTY_DIR` and back up its `workspace.json`. The workspace is single-operator. The event history records changes but shares the same trust boundary as the operator and storage administrator.

## Using the workspace

- Copy the rules from a program policy, record its source, and review the exact HTTP or HTTPS origins. Convert platform wildcard and path rules to an exact origin only when the entire origin is permitted. Leave scope unreviewed when a rule is ambiguous. Explicit exclusions take precedence.
- Record evidence, provenance, demonstrated impact, and a manual rationale for a confirmed classification. The confirmation gate checks completeness and evidence type. The reviewer assesses whether the evidence actually supports the claim. Severity is an independent field.
- Resolve scope, category, impact, and duplicate flags before approval. Duplicate matching uses the program, origin, normalized category and title, and CVE. Reports require manual approval before the workspace permits recording a submission. Approved drafts require re-approval after a program policy edit. Export Markdown, HTML, or JSON. Browser printing of the HTML export can produce a PDF.
- Record submissions, outcomes, and actual payments after they occur. Published ranges are policy metadata. Payments are recorded per report with a currency and reference.
- Select **Sync CISA KEV** to download the catalog. The tab displays the last successful sync. For a daily refresh, schedule an authenticated POST to `/api/bounty/intel/sync` on the service host with its secret supplied by the scheduler. A failed refresh preserves the previous catalog. CISA KEV membership describes the advisory and supplies no asset-specific version or exposure determination.

## Coverage and evidence

| Category | Current capability | Additional evidence or access for validation |
| --- | --- | --- |
| OWASP Top 10, OWASP API Security Top 10, CWE Top 25 | Manual categorization and evidence intake | Depends on the specific weakness and program authorization |
| Authentication, authorization, session management, business logic | Manual recording | Authorized access to relevant accounts and roles, expected behavior and observed impact. Source can help resolve ambiguous behavior |
| XSS, injection, SSRF, file handling | Manual recording | Authorized, impact-specific evidence. Source or an authenticated session can be necessary depending on context |
| Cryptography and cloud configuration | Manual recording | Configuration or inventory evidence, and authorized access where private |
| Supply chain, WordPress/CMS, published CVEs | Manual recording and CISA KEV membership | Verified product, version, configuration or prerequisite evidence, and vendor advisory or patch attribution |
| Security header observations | Record as hardening where appropriate | Capture the observed header state. Separate evidence is needed to establish impact |

There is no automated detector coverage in this workspace. The fixture tests check selected workflow rules and cannot measure detector precision, recall, F1, false-positive rate, or false-negative rate.

## Security review and continuation

The review covered the workspace data boundary and legacy network entry points. The legacy auditor and renderer accept user-supplied destinations and run pages in Playwright. The owner lookup uses browser network access and WHOIS. CRM endpoints accept client-controlled origins. These paths still require egress isolation, authentication, quotas, and redirect and DNS controls before a public production deployment. The bounty-only mode blocks legacy and demo routes on the workspace service. The guided demo remains available when running the legacy app in trusted environments.

The workspace stores evidence as text, renders it through React, and escapes HTML exports. It uses a bounded JSON body, a constant-time token comparison, no cross-origin bridge on its API, a bounded on-disk workspace, and atomic replacement for serialized in-process updates. Remove the token and restart to disable workspace access. Restrict filesystem access to the evidence and report exports.

Remaining work includes platform import adapters, additional intelligence sources, verified inventory and affected-version matching, snapshot comparisons for manually imported asset observations, structured coverage metadata, review analytics, SARIF and native PDF export, and optional tool-free AI analysis. A comprehensive audit of the legacy service remains open. The active validation laboratory and autonomous offensive testing are outside this checkpoint.

## Verification

- Backend workspace fixtures are in `backend/test/bounty.integration.mjs`. Run `npm test` in `backend/` for those and the original guided-demo suite. The browser-dependent demo regression requires a host able to launch Chromium.
- Run `npm run build` in `frontend/` to compile the application.

## V4 applicability checkpoint

Each new or revised finding gets an applicability review. Existing records can be reviewed from the finding panel. The current curated rule covers CVE-2007-3205. The PHP manual dates deprecation of the one-argument behavior to 7.2 and makes the output parameter mandatory from 8.0. PHP 8.5.13 therefore lacks the required behavior if the runtime version is accurate. Header clues and a WordPress login page are provisional evidence. Use the [PHP manual](https://www.php.net/manual/en/function.parse-str.php), [PHP migration notes](https://www.php.net/manual/en/migration80.incompatible.php), and [NVD record](https://nvd.nist.gov/vuln/detail/CVE-2007-3205) as review references.

The [PHP negative-control lab](lab/php-negative-control/README.md) checks modern PHP behavior in a network-disabled container. It does not reproduce the historic issue or establish target impact. Other categories currently use the generic evidence intake and manual review. Automatic advisory retrieval, backport resolution, automated Docker execution, and ingestion of laboratory results remain open. This workspace does not execute target tests.
