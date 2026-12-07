export async function readHuntStream(response, onProgress) {
  if (!response.ok || !response.headers.get("content-type")?.includes("application/x-ndjson")) {
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Hunt failed");
    return data;
  }
  let buffer = "";
  let result;
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  function receive(line) {
    if (!line.trim()) return;
    const event = JSON.parse(line);
    if (event.error) throw new Error(event.error);
    if (event.progress) onProgress(event.progress);
    if (event.result) result = event.result;
  }
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += value;
      const lines = buffer.split("\n");
      buffer = lines.pop();
      lines.forEach(receive);
    }
    receive(buffer);
  } finally {
    reader.releaseLock();
  }
  if (!result) throw new Error("The server ended the search before sending results.");
  return result;
}

export default function HuntDiagnostics({ result, onRetry, onExport }) {
  const counts = result.categories;
  if (!counts) return null;
  return <div className="card hunt-diagnostics">
    <h3>Search diagnostics</h3>
    <p>{counts.discovered} discovered · {counts.duplicate} duplicates · {counts.invalid} invalid URLs · {counts.pending} awaiting processing</p>
    <p>{counts.processed} processed · {counts.reachable} returned an HTTP response · {counts.unreachable} without an HTTP response</p>
    <p>{counts.verified} verified · {counts.outside} outside area · {counts.unverified} unverified · {counts.conflicting} conflicting</p>
    <p>{counts.completed} complete audits · {counts.partial} partial · {counts.failed} failed · {counts.scored} scored from available evidence</p>
    <div className="btn-row">
      <button className="btn btn-secondary" onClick={onExport}>Export diagnostics</button>{" "}
      {(counts.failed > 0 || counts.unreachable > 0 || result.providers.some(provider => provider.errors.length)) &&
        <button className="btn btn-secondary" onClick={onRetry}>Retry this search</button>}
    </div>
    <details>
      <summary>Search providers ({result.providers.length} responses)</summary>
      <ul>{result.providers.map((provider, index) => <li key={index}>
        {provider.engine || "Search"} · {provider.query} · {provider.status} · {provider.returned || 0} candidates
        {provider.errors.length > 0 && ` · ${provider.errors.join(", ")}`}
      </li>)}</ul>
    </details>
    <details>
      <summary>Needs Verification ({result.needsVerification.length})</summary>
      <ul>{result.needsVerification.map((item, index) => <li key={index}>
        {item.url} · {item.status} {item.reachability && ` · ${item.reachability.status}`}
        {item.detail && ` · ${item.detail}`}
      </li>)}</ul>
    </details>
    <details>
      <summary>Candidate outcomes ({result.diagnostics.length})</summary>
      <ul>{result.diagnostics.map((item, index) => <li key={index}>
        {item.url} · {item.status} {item.audit && ` · ${item.audit} audit`}
        {item.observedLocation && ` · ${item.observedLocation.city}, ${item.observedLocation.state}`}
        {item.reachability && ` · ${item.reachability.status}`}
      </li>)}</ul>
    </details>
  </div>;
}
