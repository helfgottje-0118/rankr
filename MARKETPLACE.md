# Rankr Bug Bounty Marketplace

The Marketplace lives within the token-protected Bug Bounty workspace. It uses the existing evidence intake, CVE and KEV review, software inventory, and report lifecycle. Each linked policy begins with scope review pending. Imports and reviews are passive. Program descriptions cannot trigger scans, laboratory execution, or submissions.

## Deploy

1. Use Node.js 22 and install dependencies with `npm ci` in `backend/` and `frontend/`. Set up Playwright Chromium in the backend environment with `npx playwright install chromium` if running the website-audit regression.
2. In `frontend/`, run `npm run build`. Serve `frontend/dist/` over HTTPS and proxy same-origin `/api/bounty/` to the backend.
3. Start the backend from `backend/` with `RANKR_BIND_HOST=127.0.0.1`, `RANKR_BOUNTY_ONLY=1`, a private `RANKR_BOUNTY_DIR`, and a secret `RANKR_BOUNTY_TOKEN` of at least 32 characters. See [the workspace guide](BOUNTY.md) for startup and token handling. Run the combined app in a trusted environment to use lead discovery and website auditing.
4. Run one backend instance per data directory. Back up `workspace.json` before upgrading. The existing atomic JSON datastore adds the optional `marketplace.programs`, `marketplace.saved`, and `marketplace.notices` fields, a workspace program's `marketplaceId` link, and optional `award` and `payment.date` fields on findings. Existing records load without a migration.

## Sources and refresh

| Source | Import path |
| --- | --- |
| HackerOne | Official authenticated Hacker API for public program metadata, plus reviewed snapshots for amounts and detailed policy |
| Bugcrowd, YesWeHack, Intigriti | Official directory links and reviewed snapshots |
| Apple, Google, Microsoft, Meta | Official vendor links and reviewed snapshots |
| Independent disclosures | Reviewed snapshots of the organization's official policy |

For HackerOne, set `RANKR_H1_USER` and `RANKR_H1_TOKEN` in the service environment. The [Hacker API](https://api.hackerone.com/hacker-resources/#get-programs) sync examines the first five pages, at up to 100 records per page, and discards non-public records. API metadata includes the policy text when it fits the storage limit. Missing structured rewards and scope remain unknown. Reviewed snapshots take precedence.

Import reviewed JSON from **Program sources and updates**, or set `RANKR_MARKETPLACE_FEED` to an absolute path for a trusted local JSON array. Configure a daily service scheduler to POST to `http://127.0.0.1:3002/api/bounty/marketplace/sync`, using the service token from protected environment configuration. For example, run the following from the scheduler with the same secret loaded into its environment.

```sh
node --input-type=module -e '
const token = process.env.RANKR_BOUNTY_TOKEN;
if (!token) throw new Error("Workspace token is missing");
const response = await fetch("http://127.0.0.1:3002/api/bounty/marketplace/sync", {
  method: "POST", headers: { Authorization: "Bearer " + token },
});
if (!response.ok) throw new Error("Marketplace sync failed (" + response.status + ")");
console.log(await response.text());
'
```

A reviewed feed needs refreshed source data to detect changes. Record closures explicitly. Absence from a refresh preserves the previous snapshot. The dashboard displays in-app notices for new programs and material policy changes. Snapshots expire for eligibility review after 30 days. The first launch starts with an empty catalog.

### Snapshot contract

Use a JSON array. Each object requires `platform`, `company`, `name`, official HTTPS `url`, and `verifiedAt` as an ISO UTC timestamp or ISO date. Enter the date the policy was verified. Optional fields include:

- `visibility` of `Public` or `Private` and `status` of `Open`, `Paused`, `Closed`, or `Unknown`.
- `rewardKind` of `paid`, `unpaid`, or `unknown`. A paid program can have an empty schedule if amounts are unpublished.
- `rewards` as a list of objects with a `label` such as the published severity, uppercase ISO `currency`, and `min` and/or `max`. Amounts are integer hundredths of the stated currency unit. Use equal bounds for a published fixed amount. Use a missing minimum for an advertised cap. A one-sided tier matches only the published amount, while a two-sided tier can match the full published interval.
- `categories`, `authorizedAssets`, `excludedAssets`, `technologies`, `methods`, `qualifications`, and `assetTypes` as string arrays. The predefined asset filters use Web applications, APIs, Mobile applications, Open-source software, and Cloud infrastructure.
- `rules` and `restrictions` as text.

The importer uses the canonical policy URL, with query, fragment, and trailing slash removed, as the program identity. It rejects conflicting snapshots for the same date and conflicts for the same currency and reward label. USD bands use published USD amounts. Currency filters use the original currency and earnings aggregate each currency separately. The earnings ledger records one award and one cumulative payment entry per accepted report. Use the actual receipt date for monthly and annual reporting.

## Review and lab

Open **Review in workspace** to create or open a linked program. Review the official policy and enter exact authorized HTTP(S) origins and allowed categories. Published exclusions take precedence. Ambiguous exclusions and missing structured scope require manual review. A current program, published asset and category match, and eligible Rankr evidence can produce a potential eligibility result. A material policy update invalidates previous approval before recording submission.

The lab view and matching findings open the instructions for the existing network-disabled PHP regression fixture. See [the lab guide](lab/php-negative-control/README.md) for the isolated Compose setup and expected behavior.
