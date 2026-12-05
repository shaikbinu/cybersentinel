import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Threat intelligence: known-bad indicators (abuse.ch, Spamhaus, MISP), the alerts that matched them, and the
// vulnerability feeds (CISA KEV, NVD). Feed content is untrusted and shown as plain text only.

interface FeedItem { id: string; title: string; summary: string | null; severity: string; published_at: string; url: string | null }
interface Match { ip: string; alerts: number; hosts: number; last: string; max_level: number; indicator: string; source: string; description: string; severity: string }
interface Summary {
  days: number;
  feeds: { source: string; last_success: string | null; last_error: string | null; items: number }[];
  indicators: Record<string, number>;
  matches: Match[];
  kev: FeedItem[];
  nvd_critical: FeedItem[];
  advisories?: (FeedItem & { source: string })[];
}
interface Hit { value: string; kind: string; source: string; description: string; severity: string; last_seen: string }

const FEED_NAMES: Record<string, string> = {
  cisa_kev: "CISA KEV", nvd: "NVD", feodo: "abuse.ch Feodo Tracker", spamhaus_drop: "Spamhaus DROP", misp: "MISP",
};

function FeedList({ label, items }: { label: string; items: FeedItem[] }) {
  if (items.length === 0) return <p className="muted">Nothing yet.</p>;
  return (
    <ul className="feed-list" aria-label={label}>
      {items.map((f) => (
        <li key={f.id}>
          <span className={`sev sev-${f.severity}`}>{f.severity}</span>{" "}
          {f.url ? <a href={f.url} target="_blank" rel="noreferrer noopener">{f.title}</a> : f.title}
          <span className="muted small"> · {fmtDateTime(f.published_at)}</span>
        </li>
      ))}
    </ul>
  );
}

export function Intel() {
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Hit[] | null>(null);
  const mispUrl = `https://${window.location.hostname}:8443/`;

  useEffect(() => {
    api<Summary>("/intel/summary").then(setData).catch((e: Error) => setError(e.message));
  }, []);

  const lookup = async (e: FormEvent) => {
    e.preventDefault();
    try {
      setHits(await api<Hit[]>(`/intel/indicators?q=${encodeURIComponent(q.trim())}`));
      setError("");
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <>
      <div className="row-between">
        <h1>Threat Intelligence</h1>
        <a className="btn-link" href={mispUrl} target="_blank" rel="noreferrer noopener">Open MISP</a>
      </div>
      {error && <p role="alert" className="error">{error}</p>}

      <h2>Alerts from known-bad addresses ({data?.days ?? 7} days)</h2>
      {data && data.matches.length === 0 ? (
        <p className="muted">No alert came from an address on the indicator lists.</p>
      ) : (
        <div className="table-wrap">
          <table aria-label="Indicator matches">
            <thead><tr><th>Address</th><th>Listed by</th><th>Why</th><th>Alerts</th><th>Hosts</th><th>Last seen</th></tr></thead>
            <tbody>
              {data?.matches.map((m) => (
                <tr key={m.ip}>
                  <td className="mono">{m.ip}{m.indicator !== m.ip && <small className="muted"> in {m.indicator}</small>}</td>
                  <td>{m.source}</td>
                  <td>{m.description}</td>
                  <td>{m.alerts}</td>
                  <td>{m.hosts}</td>
                  <td title={fmtDateTime(m.last)}>{ago(m.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2>Look up an indicator</h2>
      <form className="row" onSubmit={(e) => void lookup(e)} aria-label="Indicator lookup">
        <label className="grow">IP address, domain or hash<input value={q} onChange={(e) => setQ(e.target.value)} minLength={3} required /></label>
        <button type="submit">Look up</button>
      </form>
      {hits && (hits.length === 0 ? <p className="muted">Not on any indicator list.</p> : (
        <div className="table-wrap">
          <table className="compact" aria-label="Lookup results">
            <thead><tr><th>Indicator</th><th>Type</th><th>Listed by</th><th>Why</th></tr></thead>
            <tbody>
              {hits.map((h) => (
                <tr key={`${h.source}-${h.value}`}><td className="mono">{h.value}</td><td>{h.kind}</td><td>{h.source}</td><td>{h.description}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}

      <h2>Sources</h2>
      <div className="table-wrap">
        <table className="compact" aria-label="Intelligence sources">
          <thead><tr><th>Source</th><th>Items</th><th>Last update</th><th>State</th></tr></thead>
          <tbody>
            {data?.feeds.map((f) => (
              <tr key={f.source}>
                <td>{FEED_NAMES[f.source] ?? f.source}</td>
                <td>{data.indicators[FEED_NAMES[f.source] ?? f.source] ?? f.items}</td>
                <td>{f.last_success ? ago(f.last_success) : "never"}</td>
                <td>{f.last_error ? <span className="chip bad" title={f.last_error}>error</span> : <span className="chip good">ok</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid-2">
        <section><h2>Newly exploited (CISA KEV)</h2><FeedList label="CISA KEV" items={data?.kev ?? []} /></section>
        <section><h2>New critical CVEs (NVD)</h2><FeedList label="NVD critical" items={data?.nvd_critical ?? []} /></section>
        {(data?.advisories?.length ?? 0) > 0 && (
          <section><h2>Advisories (added feeds)</h2><FeedList label="Advisories" items={(data?.advisories ?? []).map((a) => ({ ...a, title: `${a.source}: ${a.title}` }))} /></section>
        )}
      </div>
    </>
  );
}
