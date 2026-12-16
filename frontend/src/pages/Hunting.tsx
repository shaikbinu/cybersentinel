import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Threat Hunting: a library of hypothesis-led hunts and a free search, both read-only over the alerts Cyber Sentinel
// already stores. Every run is recorded in the audit log.

interface Hunt { key: string; title: string; hypothesis: string; mitre: string[]; next_steps: string }
interface Library { hunts: Hunt[]; max_days: number; max_rows: number }
interface Row { id: number; ts: string; source: string; severity: string; level: number; rule_id: string; rule: string; agent: string | null; src_ip: string | null; mitre: string[]; note: string }
interface Result { rows: Row[]; capped: boolean; days: number }

const DAYS = [1, 7, 30, 90];

function Results({ r, title }: { r: Result; title: string }) {
  if (r.rows.length === 0) return <p className="muted">Nothing found in the last {r.days} day(s). That is a good result: the hypothesis is not supported by the stored alerts.</p>;
  const hosts = new Set(r.rows.map((x) => x.agent).filter(Boolean)).size;
  return (
    <>
      <p className="small">
        <strong>{r.rows.length}{r.capped ? "+" : ""}</strong> alert(s) on <strong>{hosts}</strong> computer(s) in the last {r.days} day(s)
        {r.capped && <span className="muted"> · showing the newest {r.rows.length}; narrow the search to see the rest</span>}
      </p>
      <div className="table-wrap">
        <table aria-label={`Results: ${title}`} className="compact">
          <thead><tr><th>When</th><th>Severity</th><th>Alert</th><th>Computer</th><th>Source address</th><th>MITRE</th><th>Why it matched</th></tr></thead>
          <tbody>
            {r.rows.map((x) => (
              <tr key={x.id}>
                <td title={fmtDateTime(x.ts)}>{ago(x.ts)}</td>
                <td><span className={`sev sev-${x.severity}`}>{x.severity}</span> <small className="muted">L{x.level}</small></td>
                <td>{x.rule} <small className="muted">#{x.rule_id} · {x.source}</small></td>
                <td>{x.agent ?? ""}</td>
                <td className="mono small">{x.src_ip ?? ""}</td>
                <td className="mono small">{x.mitre.join(", ")}</td>
                <td className="small">{x.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Search({ days }: { days: number }) {
  const [f, setF] = useState({ text: "", agent: "", src_ip: "", rule_id: "", mitre: "", min_level: "" });
  const [r, setR] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const set = (k: keyof typeof f) => (e: ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const run = (e: FormEvent) => {
    e.preventDefault();
    const q = new URLSearchParams({ days: String(days) });
    Object.entries(f).forEach(([k, v]) => { if (v.trim()) q.set(k, v.trim()); });
    setBusy(true);
    setError("");
    api<Result>(`/hunting/search?${q}`, { method: "POST" }).then(setR).catch((x: Error) => setError(x.message)).finally(() => setBusy(false));
  };
  return (
    <section className="card" aria-label="Free search">
      <h2 style={{ marginTop: 0 }}>Free search</h2>
      <form onSubmit={run} className="row">
        <label className="grow">Alert text <input value={f.text} onChange={set("text")} placeholder="for example powershell" /></label>
        <label>Computer <input value={f.agent} onChange={set("agent")} /></label>
        <label>Source address <input value={f.src_ip} onChange={set("src_ip")} placeholder="starts with" /></label>
        <label>Rule ID <input value={f.rule_id} onChange={set("rule_id")} /></label>
        <label>MITRE <input value={f.mitre} onChange={set("mitre")} placeholder="T1059" /></label>
        <label>Level at least <input value={f.min_level} onChange={set("min_level")} inputMode="numeric" /></label>
        <button type="submit" disabled={busy}>{busy ? "Searching…" : "Search"}</button>
      </form>
      {error && <p role="alert" className="error">{error}</p>}
      {r && <Results r={r} title="Free search" />}
    </section>
  );
}

export function Hunting() {
  const [lib, setLib] = useState<Library | null>(null);
  const [days, setDays] = useState(7);
  const [open, setOpen] = useState<string | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => { api<Library>("/hunting/hunts").then(setLib).catch((x: Error) => setError(x.message)); }, []);
  const run = (h: Hunt) => {
    setOpen(h.key);
    setResult(null);
    setBusy(true);
    setError("");
    api<Result>(`/hunting/hunts/${h.key}/run?days=${days}`, { method: "POST" }).then(setResult)
      .catch((x: Error) => setError(x.message)).finally(() => setBusy(false));
  };
  const current = lib?.hunts.find((h) => h.key === open);
  return (
    <>
      <h1>Threat Hunting</h1>
      <p className="muted small">
        Look for attackers the rules did not flag on their own. Each hunt tests one idea against the alerts already stored here
        (Wazuh, Sysmon, FortiGate, SentinelOne, Clear NDR, Microsoft 365). Read-only; every run is recorded in the audit log.
      </p>
      <div className="row" style={{ marginBottom: "0.75rem" }}>
        <label>Look back
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {DAYS.map((d) => <option key={d} value={d}>{d === 1 ? "24 hours" : `${d} days`}</option>)}
          </select>
        </label>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {lib && (
        <div className="hunt-grid" aria-label="Hunt library">
          {lib.hunts.map((h) => (
            <article key={h.key} className={`card hunt ${open === h.key ? "hunt-open" : ""}`}>
              <h3>{h.title}</h3>
              <p className="small">{h.hypothesis}</p>
              <div className="hunt-foot">
                <span className="mono small muted">{h.mitre.join(" ")}</span>
                <button className="ghost" onClick={() => run(h)} disabled={busy}>Run hunt</button>
              </div>
            </article>
          ))}
        </div>
      )}
      {current && (
        <section className="card" aria-label={`Hunt: ${current.title}`}>
          <h2 style={{ marginTop: 0 }}>{current.title}</h2>
          {busy && <p className="muted">Hunting…</p>}
          {result && <Results r={result} title={current.title} />}
          {result && result.rows.length > 0 && <p className="small"><strong>Next steps:</strong> {current.next_steps}</p>}
        </section>
      )}
      <Search days={days} />
    </>
  );
}
