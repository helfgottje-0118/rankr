# Geographic lead discovery

## Run a search

Start Rankr as described in [Quick start](README.md#quick-start). In **Find leads**, select **Exact city only** and enter a city and state. The requested area and the verified business address are separate fields in the dashboard, CSV, JSON diagnostics, and new CRM exports.

Use **Within a radius** to choose 5, 10, 25, 50 or a custom distance up to 250 miles. Charleston, SC has a built-in center. For other cities, supply a latitude and longitude. Radius mode measures straight-line distances and still requires the selected state. **Entire state** uses the state boundary and ignores the city field. The candidate limit caps processing at 500 and may yield fewer businesses. Discovery is capped at 24 query variants per run.

## How the stages work

1. Providers run independently for each query. Rankr deduplicates candidate hosts within each requested boundary and accounts for duplicates, invalid URLs, and candidates beyond the processing budget.
2. Rankr reads public HTML from the candidate site and up to two linked contact or office pages on the same host. It extracts full street addresses from structured metadata or rendered address text and cross-checks them with the [US Census geocoder](https://www.census.gov/data/developers/data-sets/Geocoding-services.html). Census place boundaries distinguish Charleston from nearby municipalities that could share a mailing city. Unknown or contradictory evidence goes to **Needs Verification**.
3. Verified businesses stay in the results after an audit failure. The hunt performs passive page metadata checks and shows the resulting partial score separately from full audit and Prime Lead scores. Use the separate website audit for a full browser assessment. HTTP 403 and 429 are HTTP responses, while DNS, TLS, timeouts and redirect problems have separate diagnostic messages.
4. Website email addresses are retained when their domains match the business site or a subdomain. Independently verified relationships with external email domains are outside this integration.

## Diagnostics and data

Search diagnostics show each provider query and the outcome of every candidate returned to Rankr. A discovery hit may be de-duplicated, invalid, pending, geographically rejected, awaiting verification, or verified. Among processed candidates, geographic outcome totals reconcile with the processed count. Reachability and audit counts describe separate stages. The totals begin after provider-side filtering for known directories, social sites and unusable links.

Use **Export diagnostics** to save a completed run, or cancel a live run to stop scheduling additional work. In-flight requests finish within their individual timeouts. **Retry this search** starts a new run using the last submitted settings. Raw website evidence and candidate decisions are isolated per run. Successful geocodes are cached for ten minutes by complete address. Job state is not persisted across reloads.

Rankr has no historical lead database. Older CRM records and exported CSVs were not rewritten. New exports carry the verified address. Review historical CRM entries and back them up before correcting them with your CRM's tooling. The legacy cached audit details are separate from search-specific lead details.

Public provider pages can return challenges, rate limits, or markup the parser cannot read. Continue with a working provider or configure a permitted API integration separately. A missing address, unavailable geocoder, or unsupported locality can lower recall. A Census address match cross-checks geography and is not a business license or contact ownership check.
