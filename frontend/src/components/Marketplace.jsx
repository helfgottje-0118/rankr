import React, { useState } from "react";
import { bands, categories, overlaps } from "./rewards.mjs";

const amounts = [100, 500, 1000, 2000, 5000, 10000];
const tabs = ["All opportunities", ...amounts.map(value =>
  `$${value.toLocaleString("en-US")}${value === 10000 ? "+" : ""} opportunities`),
"Saved programs", "Findings requiring review", "Laboratory demonstrations", "Submitted reports", "Earnings"];
const dimensions = [
  ["platform", "Platform"], ["categories", "Vulnerability category"],
  ["technologies", "Technology"], ["visibility", "Visibility"], ["status", "Program status"],
  ["qualifications", "Researcher qualification"], ["methods", "Permitted assessment method"],
  ["assetTypes", "Asset type"],
];
const assetTypes = ["Web applications", "APIs", "Mobile applications", "Open-source software", "Cloud infrastructure"];

function cents(value, fallback) {
  if (!value) return fallback;
  return /^\d{1,12}(?:\.\d{1,2})?$/.test(value) ? Math.round(Number(value) * 100) : NaN;
}

function display(value, currency) {
  return value == null ? "Unpublished" : `${currency} ${(value / 100).toLocaleString("en-US", { maximumFractionDigits: 2 })}`;
}

function publishedBound(program, key) {
  const grouped = new Map();
  for (const tier of program.rewards) {
    if (tier[key] == null) continue;
    grouped.set(tier.currency, Math[key](tier[key], grouped.get(tier.currency) ?? tier[key]));
  }
  return [...grouped].map(([currency, value]) => display(value, currency)).join(" · ") || "Unpublished";
}

function paidTotals(findings, key, period = "") {
  const grouped = new Map();
  for (const item of findings) {
    const entry = item[key];
    if (!entry || !(entry.date || entry.recordedAt).startsWith(period)) continue;
    const [whole, fraction = ""] = entry.amount.split(".");
    const amount = BigInt(whole) * 10000n + BigInt(fraction.padEnd(4, "0"));
    grouped.set(entry.currency, (grouped.get(entry.currency) || 0n) + amount);
  }
  return [...grouped].map(([currency, value]) => {
    const fraction = String(value % 10000n).padStart(4, "0").replace(/0+$/, "");
    return `${currency} ${(value / 10000n).toLocaleString("en-US")}${fraction ? `.${fraction}` : ""}`;
  }).join(" · ") || "None recorded";
}

export function Laboratory() {
  return <div>
    <h3>PHP parser regression fixture</h3>
    <p>CVE-2007-3205. The modern PHP fixture requires an explicit output array and keeps parsed values in that array. The historical advisory concerns implicit writes to the caller’s scope.</p>
    <p>From the Rankr checkout, run the isolated fixture. The container receives no target URL and uses no network.</p>
    <pre>docker compose -f lab/php-negative-control/compose.yaml up --build --abort-on-container-exit --exit-code-from php-negative-control</pre>
  </div>;
}

export default function Marketplace({ data, mutate, selectPolicy }) {
  const [tab, setTab] = useState(0);
  const [filters, setFilters] = useState({});
  const [sort, setSort] = useState("updated");
  const [notice, setNotice] = useState("");
  const marketplace = data.marketplace;
  const programs = marketplace.programs || [];
  const saved = marketplace.saved || [];
  const findings = data.findings;
  const amount = amounts[tab - 1];
  const currency = amount ? "USD" : filters.currency || "USD";
  const low = amount ? amount * 100 : cents(filters.exact || filters.min, 1);
  const high = amount ? (amount === 10000 ? Infinity : low) : cents(filters.exact || filters.max, Infinity);
  const amountFilter = amount || filters.exact || filters.min || filters.max;
  const valueForSort = program => Math.max(0, ...program.rewards.filter(tier => tier.currency === currency)
    .map(tier => tier.max ?? tier.min));
  const visible = programs.filter(program =>
    (tab !== 7 || saved.includes(program.id)) &&
    (!amountFilter || program.rewards.some(tier => tier.currency === currency && overlaps(tier, low, high))) &&
    (!filters.band || categories(program).includes(filters.band)) &&
    dimensions.every(([key]) => !filters[key] || [program[key]].flat().includes(filters[key])))
    .sort((a, b) => {
      if (sort === "reward") return valueForSort(b) - valueForSort(a);
      if (sort === "technology") return a.technologies.join(", ").localeCompare(b.technologies.join(", "));
      if (sort === "category") return a.categories.join(", ").localeCompare(b.categories.join(", "));
      return b.updatedAt.localeCompare(a.updatedAt);
    });
  const update = (key, value) => setFilters({ ...filters, [key]: value });
  const select = (key, label, values, selected, onChange) => <label key={key}>{label}
    <select value={selected || ""} onChange={event => onChange(event.target.value)}>
      <option value="">Any</option>{values.map(value => <option key={value}>{value}</option>)}
    </select>
  </label>;
  const date = new Date();
  const year = String(date.getFullYear());
  const month = `${year}-${String(date.getMonth() + 1).padStart(2, "0")}`;

  return <section aria-label="Bounty marketplace">
    <h2>Marketplace</h2>
    <nav className="bounty-actions" aria-label="Marketplace views">{tabs.map((label, index) =>
      <button type="button" key={label} aria-pressed={tab === index} onClick={() => setTab(index)}>{label}</button>)}</nav>
    {tab <= 7 && <>
      <details>
        <summary>Program sources and updates</summary>
        <ul>{Object.entries(marketplace.sources).map(([source, url]) => <li key={source}>
          {url ? <a href={url} target="_blank" rel="noreferrer">{source}</a> : "Independent disclosure programs"}
        </li>)}</ul>
        <button type="button" onClick={() => mutate("/marketplace/sync", {}, result =>
          setNotice(Object.values(result).map(item => `${item.imported} records checked, ${item.updates} updates`).join(" · ")))}>
          Sync configured sources
        </button>
        <p role="status">{notice}</p>
        <form onSubmit={event => {
          event.preventDefault();
          const file = new FormData(event.currentTarget).get("snapshot");
          mutate("/marketplace/import", async () => ({ programs: JSON.parse(await file.text()) }),
            result => setNotice(`${result.imported} records checked, ${result.updates} updates`));
        }}>
          <label>Reviewed program snapshots (JSON)<input name="snapshot" type="file" accept=".json,application/json" required /></label>
          <button>Import snapshots</button>
        </form>
        <ul>{[...(marketplace.notices || [])].reverse().map((item, index) => <li key={index}>
          {item.at.slice(0, 10)} · {item.name} · {item.changes.join(", ")}
        </li>)}</ul>
      </details>
      <details open>
        <summary>Filters and sorting</summary>
        <div className="marketplace-filters">
          {dimensions.map(([key, label]) => select(key, label,
            [...new Set([...programs.flatMap(item => item[key] || []), ...(key === "assetTypes" ? assetTypes : [])])].sort(),
            filters[key], value => update(key, value)))}
          {select("band", "USD reward band", [...bands.map(([label]) => label), "Unpaid disclosure", "Reward unknown"],
            filters.band, value => update("band", value))}
          {!amount && <>
            <label>Reward currency<select value={currency} onChange={event => update("currency", event.target.value)}>
              {[...new Set(["USD", ...programs.flatMap(item => item.rewards.map(tier => tier.currency))])].sort()
                .map(code => <option key={code}>{code}</option>)}
            </select></label>
            {[["exact", "Exact reward"], ["min", "Range minimum"], ["max", "Range maximum"]].map(([key, label]) =>
              <label key={key}>{label}<input inputMode="decimal" value={filters[key] || ""} onChange={event => update(key, event.target.value)} /></label>)}
          </>}
          <label>Sort by<select value={sort} onChange={event => setSort(event.target.value)}>
            <option value="updated">Recently updated</option><option value="reward">Published reward</option>
            <option value="technology">Technology</option><option value="category">Vulnerability category</option>
          </select></label>
        </div>
        <button type="button" onClick={() => setFilters({})}>Clear filters</button>
      </details>
      {amountFilter && !(low <= high) && <p role="alert">Enter a valid reward amount or ordered range.</p>}
      <p>{visible.length} opportunities. Published amounts are advertised. Awards depend on program review.</p>
      {visible.map(item => <details key={item.id}>
        <summary>{item.company} · {item.name} · {item.platform} · {categories(item).join(", ")}{item.stale ? " · Review date expired" : ""}</summary>
        <p>{item.status} · {item.visibility} · Last verified {item.verifiedAt.slice(0, 10)}</p>
        <dl>
          <dt>Published minimum</dt><dd>{publishedBound(item, "min")}</dd>
          <dt>Published maximum</dt><dd>{publishedBound(item, "max")}</dd>
          <dt>Published reward tiers</dt><dd>{item.rewards.map(tier =>
            `${tier.label}: ${tier.min == null ? "up to " + display(tier.max, tier.currency)
              : tier.max == null ? "from " + display(tier.min, tier.currency)
                : `${display(tier.min, tier.currency)}–${display(tier.max, tier.currency)}`}`).join("\n") || "Unpublished"}</dd>
          {[...dimensions.filter(([key]) => Array.isArray(item[key])), ["authorizedAssets", "Authorized assets"],
            ["excludedAssets", "Excluded assets"], ["restrictions", "Automated testing restrictions"], ["rules", "Program rules"]].map(([key, label]) =>
            <React.Fragment key={key}><dt>{label}</dt><dd>{[item[key]].flat().filter(Boolean).join("\n") || "Unpublished"}</dd></React.Fragment>)}
        </dl>
        <div className="bounty-actions">
          <a href={item.url} target="_blank" rel="noreferrer">Official policy</a>
          <button type="button" onClick={() => mutate(`/marketplace/${item.id}/save`, { saved: !saved.includes(item.id) })}>
            {saved.includes(item.id) ? "Remove bookmark" : "Save program"}
          </button>
          <button type="button" onClick={() => mutate(`/marketplace/${item.id}/review`, {}, selectPolicy)}>Review in workspace</button>
        </div>
      </details>)}
    </>}
    {tab === 8 && <FindingList findings={findings.filter(item => ["Draft", "Approved"].includes(item.reportState))} />}
    {tab === 9 && <Laboratory />}
    {tab === 10 && <FindingList findings={findings.filter(item => ["Submitted", "Accepted", "Rejected", "Duplicate"].includes(item.reportState))} />}
    {tab === 11 && <>
      <dl>
        <dt>Confirmed awards</dt><dd>{paidTotals(findings, "award")}</dd>
        <dt>Actual payments received</dt><dd>{paidTotals(findings, "payment")}</dd>
        <dt>Monthly earnings ({month})</dt><dd>{paidTotals(findings, "payment", month)}</dd>
        <dt>Annual earnings ({year})</dt><dd>{paidTotals(findings, "payment", year)}</dd>
      </dl>
      <FindingList findings={findings.filter(item => item.payment || item.award)} />
    </>}
  </section>;
}

function FindingList({ findings }) {
  if (!findings.length) return <p>No matching finding records.</p>;
  return <ul>{findings.map(item => <li key={item.id}>
    <a href={`#finding-${item.id}`}>{item.title}</a> · {item.reportState === "Submitted" ? "Submitted · pending decision" : item.reportState}
    {item.marketplaceReview && ` · ${item.marketplaceReview}`}
    {item.award && ` · Award ${item.award.currency} ${item.award.amount}`}
    {item.payment && ` · Payment ${item.payment.currency} ${item.payment.amount}`}
  </li>)}</ul>;
}
