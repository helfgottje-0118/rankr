import React, { useState } from "react";
import Marketplace, { Laboratory } from "./Marketplace.jsx";
import "./bounty.css";

const policyFields = [
  ["name", "Program name"], ["source", "Policy reference"], ["inScope", "In-scope origins, one per line"],
  ["outOfScope", "Out-of-scope origins, one per line"], ["eligible", "Eligible categories, one per line"],
  ["excluded", "Excluded categories, one per line"], ["restrictions", "Testing restrictions"],
  ["rateLimits", "Rate limits"], ["requirements", "Program requirements"], ["disclosure", "Disclosure policy"],
  ["publishedBounty", "Published bounty range"],
];
const findingFields = [
  ["title", "Title"], ["asset", "Exact HTTP(S) origin"], ["category", "Category"], ["summary", "Executive summary"],
  ["explanation", "Technical explanation"], ["evidence", "Evidence"], ["source", "Evidence provenance"],
  ["impact", "Demonstrated impact"], ["severityReason", "Severity justification"], ["reviewReason", "Manual review rationale"],
  ["cve", "CVE"], ["cwe", "CWE"], ["remediation", "Remediation"], ["references", "References"], ["limitations", "Limitations"],
];
const longFields = new Set(["inScope", "outOfScope", "eligible", "excluded", "restrictions", "requirements",
  "disclosure", "summary", "explanation", "evidence", "impact", "severityReason", "reviewReason", "remediation", "references", "limitations"]);

function Fields({ fields, values, update }) {
  return fields.map(([key, label]) => {
    const Input = longFields.has(key) ? "textarea" : "input";
    return <label key={key}>{label}<Input name={key} value={values[key] ?? ""}
      onChange={event => update({ ...values, [key]: event.target.value })} maxLength={8000} /></label>;
  });
}

function Select({ label, values, value, onChange }) {
  return <label>{label}<select value={value} onChange={event => onChange(event.target.value)}>
    {values.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
  </select></label>;
}

const options = values => values.map(value => [value, value]);
const newFinding = { status: "Not tested", severity: "Unrated", evidenceType: "Observation" };
const nextStates = { Draft: ["Approved"], Approved: ["Submitted"], Submitted: ["Accepted", "Rejected", "Duplicate"] };

export default function BountyWorkspace() {
  const [token, setToken] = useState("");
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [program, setProgram] = useState({});
  const [finding, setFinding] = useState(newFinding);
  const [cve, setCve] = useState("");
  const [lookup, setLookup] = useState(null);

  async function request(path = "", body) {
    const response = await fetch(`/api/bounty${path}`, {
      cache: "no-store", headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
      ...(body ? { method: "POST", body: JSON.stringify(body) } : {}),
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.error || `Workspace request failed (${response.status}).`);
    }
    return response;
  }

  async function refresh() {
    setData(await (await request()).json());
  }

  async function run(action) {
    setBusy(true);
    setError("");
    try { await action(); } catch (err) { setError(err.message); } finally { setBusy(false); }
  }

  function mutate(path, payload, onResult) {
    run(async () => {
      const response = await request(path, typeof payload === "function" ? await payload() : payload);
      const result = await response.json();
      await refresh();
      onResult?.(result);
    });
  }

  function editPolicy(item) {
    setProgram({ ...item, ...Object.fromEntries(["inScope", "outOfScope", "eligible", "excluded"]
      .map(key => [key, item[key].join("\n")])) });
  }

  async function download(id, format) {
    const blob = await (await request(`/findings/${id}/report/${format}`)).blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `rankr-report.${format}`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const records = data?.findings || [];
  const catalog = data?.catalogs?.[0];
  return <div className="bounty-workspace">
    <h1>Bug Bounty</h1>
    {error && <p role="alert">{error}</p>}
    {!data ? <form onSubmit={event => { event.preventDefault(); run(refresh); }}>
      <label>Workspace token<input type="password" value={token} onChange={event => setToken(event.target.value)} required /></label>
      <button disabled={busy}>Open workspace</button>
    </form> : <fieldset disabled={busy}>
      <div className="bounty-actions">
        <button onClick={() => run(refresh)}>Refresh</button>
        <button onClick={() => { setToken(""); setData(null); setProgram({}); setFinding(newFinding); setCve(""); setLookup(null); }}>Lock workspace</button>
      </div>
      <Marketplace data={data} mutate={mutate} selectPolicy={item => {
        editPolicy(item);
        document.getElementById("workspace-programs")?.scrollIntoView();
      }} />
      <section>
        <h2>Research statistics</h2>
        <p>{records.length} findings · {records.filter(item => item.status === "Confirmed").length} confirmed · {records.filter(item => item.status === "Potential").length} potential · {records.filter(item => item.status === "False positive").length} false positives</p>
        <p>{records.filter(item => ["Submitted", "Accepted", "Rejected", "Duplicate"].includes(item.reportState)).length} submitted · {records.filter(item => item.reportState === "Accepted").length} accepted · {records.filter(item => item.reportState === "Rejected").length} rejected · {records.filter(item => item.reportState === "Duplicate").length} duplicates</p>
        <p>Actual payments recorded · {records.filter(item => item.payment).length}</p>
        <ul>{records.filter(item => item.payment).map(item => <li key={item.id}>{item.payment.currency} {item.payment.amount} · {item.title}</li>)}</ul>
      </section>
      <section id="workspace-programs">
        <h2>Programs and scope</h2>
        <ul>{data.programs.map(item => <li key={item.id}><button onClick={() => editPolicy(item)}>{item.name}</button> · {item.inScope.length} recorded in-scope origins · {item.reviewed ? "Reviewed" : "Review required"}</li>)}</ul>
        <details open={program.id ? true : undefined}>
          <summary>{program.id ? "Edit program" : "Add program"}</summary>
          <form onSubmit={event => { event.preventDefault(); run(async () => {
            await request("/programs", { platform: data.platforms[0], ...program });
            await refresh(); setProgram({});
          }); }}>
            <Select label="Platform" values={options(data.platforms)} value={program.platform || data.platforms[0]}
              onChange={platform => setProgram({ ...program, platform })} />
            <Fields fields={policyFields} values={program} update={values => setProgram({ ...values, reviewed: false })} />
            <label><input type="checkbox" checked={program.reviewed === true}
              onChange={event => setProgram({ ...program, reviewed: event.target.checked })} /> Policy and scope reviewed</label>
            <div className="bounty-actions"><button>Save program</button><button type="button" onClick={() => setProgram({})}>Clear form</button></div>
          </form>
        </details>
      </section>
      <section>
        <h2>CVE intelligence</h2>
        <p>{catalog ? `CISA KEV · ${catalog.count} entries · last fetched ${new Date(catalog.retrievedAt).toLocaleString()}` : "CISA KEV has yet to be synchronized."}</p>
        <button onClick={() => run(async () => { await request("/intel/sync", {}); await refresh(); })}>Sync CISA KEV</button>
        <form onSubmit={event => { event.preventDefault(); run(async () => {
          setLookup(null);
          setLookup(await (await request(`/intel/${encodeURIComponent(cve.trim())}`)).json());
        }); }}>
          <label>CVE ID<input value={cve} onChange={event => setCve(event.target.value)} required /></label>
          <button>Look up</button>
        </form>
        {lookup && <p>{lookup.entry ? `${lookup.cve} · ${lookup.entry.title} · added ${lookup.entry.dateAdded}`
          : lookup.retrievedAt ? `${lookup.cve} is absent from the synchronized catalog.` : "Synchronize the catalog to check membership."}</p>}
      </section>
      <section>
        <h2>Findings and evidence</h2>
        {data.programs.length > 0 && <details open={finding.id ? true : undefined}>
          <summary>{finding.id ? "Revise finding" : "Record finding"}</summary>
          <form onSubmit={event => { event.preventDefault(); run(async () => {
            await request("/findings", { programId: data.programs[0].id, ...finding });
            await refresh(); setFinding(newFinding);
          }); }}>
            <Select label="Program" values={data.programs.map(item => [item.id, item.name])}
              value={finding.programId || data.programs[0].id} onChange={programId => setFinding({ ...finding, programId })} />
            <Select label="Classification" values={options(data.statuses)} value={finding.status}
              onChange={status => setFinding({ ...finding, status })} />
            <Select label="Severity" values={options(data.severities)} value={finding.severity}
              onChange={severity => setFinding({ ...finding, severity })} />
            <Select label="Evidence type" values={options(["Observation", "Version match", "Manual verification"])}
              value={finding.evidenceType} onChange={evidenceType => setFinding({ ...finding, evidenceType })} />
            <Fields fields={findingFields} values={finding} update={setFinding} />
            <div className="bounty-actions"><button>Save finding</button><button type="button" onClick={() => setFinding(newFinding)}>Clear form</button></div>
          </form>
        </details>}
        {records.map(item => <details key={item.id} id={`finding-${item.id}`}>
          <summary>{item.title} · {item.status} · {item.severity}</summary>
          <p>{item.asset} · {item.eligibility} · {item.reportState}</p>
          {item.marketplaceReview && <p>Marketplace review · {item.marketplaceReview}</p>}
          {item.cve === "CVE-2007-3205" && <details><summary>Open isolated laboratory fixture</summary><Laboratory /></details>}
          <dl>{findingFields.filter(([key]) => item[key]).map(([key, label]) =>
            <React.Fragment key={key}><dt>{label}</dt><dd>{item[key]}</dd></React.Fragment>)}</dl>
          {item.investigation && <div>
            <h3>Applicability investigation</h3>
            <dl>
              <dt>Conclusion</dt><dd>{item.investigation.status}</dd>
              <dt>Advisory applicability</dt><dd>{item.investigation.advisoryApplicability}</dd>
              <dt>Version confidence</dt><dd>{item.investigation.inventory.confidence}</dd>
              <dt>Configuration applicability</dt><dd>{item.investigation.configurationApplicability}</dd>
              <dt>Target verification</dt><dd>{item.investigation.targetVerification}</dd>
              <dt>Analysis</dt><dd>{item.investigation.analysis}</dd>
              {item.investigation.prerequisites.length > 0 && <><dt>Prerequisites</dt><dd>{item.investigation.prerequisites.join("\n")}</dd></>}
              {item.investigation.evidenceMissing.length > 0 && <><dt>Missing evidence</dt><dd>{item.investigation.evidenceMissing.join("\n")}</dd></>}
              <dt>Laboratory coverage</dt><dd>{item.investigation.lab}</dd>
            </dl>
            {item.investigation.references.length > 0 && <ul>{item.investigation.references.map(url =>
              <li key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></li>)}</ul>}
          </div>}
          {["Draft", "Approved"].includes(item.reportState) && <details>
            <summary>Investigate vulnerability</summary>
            <form onSubmit={event => {
              event.preventDefault();
              const inventory = Object.fromEntries(new FormData(event.currentTarget));
              run(async () => { await request(`/findings/${item.id}/investigate`, inventory); await refresh(); });
            }}>
              <label>Software product<input name="product" defaultValue={item.investigation?.inventory.product} /></label>
              <label>Software version<input name="version" defaultValue={item.investigation?.inventory.version} /></label>
              <label>Inventory provenance<input name="provenance" defaultValue={item.investigation?.inventory.provenance} /></label>
              <label>Version confidence<select name="confidence" defaultValue={item.investigation?.inventory.confidence || "Unknown"}>
                {["Unknown", "Header or public marker", "Verified runtime inventory"].map(value => <option key={value}>{value}</option>)}
              </select></label>
              <button>Check advisory applicability</button>
            </form>
          </details>}
          <div className="bounty-actions">
            {["Draft", "Approved"].includes(item.reportState) && <button onClick={() => setFinding(item)}>Revise</button>}
            {["md", "html", "json"].map(format => <button key={format} onClick={() => run(() => download(item.id, format))}>
              Download {format === "md" ? "Markdown" : format.toUpperCase()}
            </button>)}
            {nextStates[item.reportState]?.map(status => <button key={status} onClick={() => run(async () => {
              await request(`/findings/${item.id}/status`, { status }); await refresh();
            })}>Mark {status.toLowerCase()}</button>)}
          </div>
          {item.reportState === "Accepted" && ["award", "payment"].map(key => <form key={`${key}-${item[key]?.recordedAt || ""}`} onSubmit={event => {
            event.preventDefault();
            mutate(`/findings/${item.id}/${key}`, Object.fromEntries(new FormData(event.currentTarget)));
          }}>
            <label>{key === "award" ? "Confirmed award" : "Actual payment"}<input name="amount" inputMode="decimal" defaultValue={item[key]?.amount} required /></label>
            <label>Currency code<input name="currency" maxLength={3} defaultValue={item[key]?.currency} required /></label>
            <label>Reference<input name="reference" defaultValue={item[key]?.reference} required /></label>
            <label>Transaction date<input type="date" name="date" defaultValue={(item[key]?.date || item[key]?.recordedAt)?.slice(0, 10)} required /></label>
            <button>Record {key}</button>
          </form>)}
        </details>)}
      </section>
      <section>
        <h2>Change history</h2>
        <ol>{data.events.slice(-30).reverse().map(event => <li key={`${event.at}-${event.id}-${event.action}`}>
          {new Date(event.at).toLocaleString()} · {event.action}
          {event.details?.inScope && <details><summary>Previous program policy</summary>
            <p>{event.details.name} · {event.details.source}</p>
            <p>In scope · {event.details.inScope.join(", ") || "Unrecorded"}</p>
            <p>Out of scope · {event.details.outOfScope.join(", ") || "Unrecorded"}</p>
            <p>{event.details.restrictions}</p>
          </details>}
        </li>)}</ol>
      </section>
    </fieldset>}
  </div>;
}
