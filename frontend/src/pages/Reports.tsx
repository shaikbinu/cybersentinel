import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Reports: every printable report and CSV export the console offers, in one place. Reports open as a page to
// print or save as PDF; exports download a CSV. Each shows whether it has data yet and when it was last
// generated. Opening or downloading is recorded in the audit log by the API.

export interface ReportEntry {
  key: string; group: string; format: "pdf" | "csv"; title: string; description: string; href: string; permission: string;
  options?: Record<string, (string | number)[]>; available: boolean; ready: boolean; note: string | null;
  last: { at: string; by: string | null } | null;
}
interface RecentRow { ts: string; actor: string | null; action: string; object_id: string | null; details: Record<string, unknown> }
interface Catalogue { reports: ReportEntry[]; scope: "all" | "own"; recent: RecentRow[] }

const GROUPS = ["Executive", "Operations", "Identity", "Exposure"];
const OPTION_LABEL: Record<string, string> = { days: "Period", status: "Incidents", only: "Show", agent: "Missing agent" };
const VALUE_LABEL: Record<string, string> = {
  all: "All", open: "Open", closed: "Closed", exploited: "Actively exploited", critical: "Critical",
  sentinelone: "SentinelOne", wazuh: "Wazuh",
};
const ACTION_LABEL: Record<string, string> = {
  "report.posture": "Security posture report", "report.activity": "SOC activity report", "report.export": "Export",
  "vulnerabilities.export": "Vulnerabilities CSV", "darkweb.export": "Dark web CSV", "identity.export": "Failed sign-ins CSV",
  "endpoints.export": "Computers without protection CSV",
};
// Defaults: the first offered value, except a 30-day period where offered.
const initial = (vals: (string | number)[]) => String(vals.includes(30) ? 30 : vals[0]);
const valueText = (k: string, v: string) => (k === "days" ? `Last ${v} days` : VALUE_LABEL[v] ?? v);

export function reportLink(e: ReportEntry, chosen: Record<string, string>): string {
  const q = new URLSearchParams(chosen).toString();
  if (!q) return e.href;
  return `${e.href}${e.href.includes("?") ? "&" : "?"}${q}`;
}

function recentText(r: RecentRow): string {
  const base = r.action === "report.export" ? `${r.object_id ?? ""} CSV` : ACTION_LABEL[r.action] ?? r.action;
  const d = r.details;
  const bits = [typeof d.days === "number" ? `${d.days} days` : null, typeof d.rows === "number" ? `${d.rows} rows` : null,
    typeof d.score === "number" ? `score ${d.score}` : null].filter(Boolean);
  return bits.length ? `${base} (${bits.join(", ")})` : base;
}

function ReportCard({ e, onUse }: { e: ReportEntry; onUse: () => void }) {
  const opts = e.options ?? {};
  const [chosen, setChosen] = useState<Record<string, string>>(
    () => Object.fromEntries(Object.entries(opts).map(([k, v]) => [k, initial(v)])));
  const href = reportLink(e, chosen);
  const pdf = e.format === "pdf";
  return (
    <article className="card report-card" aria-label={e.title}>
      <div className="row-between">
        <h3>{e.title}</h3>
        <span className={`chip ${pdf ? "good" : "idle"}`}>{pdf ? "PDF" : "CSV"}</span>
      </div>
      <p className="muted small">{e.description}</p>
      {Object.keys(opts).length > 0 && (
        <div className="row">
          {Object.entries(opts).map(([k, vals]) => (
            <label key={k}>{OPTION_LABEL[k] ?? k}{" "}
              <select aria-label={OPTION_LABEL[k] ?? k} value={chosen[k]} onChange={(x) => setChosen({ ...chosen, [k]: x.target.value })} disabled={!e.ready}>
                {vals.map((v) => <option key={String(v)} value={String(v)}>{valueText(k, String(v))}</option>)}
              </select>
            </label>
          ))}
        </div>
      )}
      <div className="row-between report-foot">
        <small className="muted">
          {e.last ? <span title={fmtDateTime(e.last.at)}>Last generated {ago(e.last.at)}{e.last.by ? ` by ${e.last.by}` : ""}</span>
            : e.ready ? "Not generated yet" : e.note}
        </small>
        {e.ready ? (
          pdf ? <a className="btn-link" href={href}>Open report</a>
            : <a className="btn-link ghost" href={href} download onClick={() => window.setTimeout(onUse, 1500)}>Download CSV</a>
        ) : <span className="chip idle" title={e.note ?? undefined}>No data yet</span>}
      </div>
    </article>
  );
}

export function Reports() {
  const [d, setD] = useState<Catalogue | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    api<Catalogue>("/reports").then((x) => { setD(x); setError(""); }).catch((x: Error) => setError(x.message));
  }, []);
  useEffect(load, [load]);

  if (error && !d) return <p role="alert" className="error">{error}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const mine = d.reports.filter((e) => e.available);
  const hidden = d.reports.length - mine.length;
  return (
    <>
      <h1>Reports</h1>
      <p className="muted">
        Reports open as a page you can print or save as PDF; exports download a CSV for a spreadsheet. Every report opened and every
        export downloaded is recorded in the audit log, because they list accounts and hosts.
      </p>
      {GROUPS.map((g) => {
        const items = mine.filter((e) => e.group === g);
        if (!items.length) return null;
        return (
          <section key={g} aria-label={g}>
            <h2 className="section-title">{g}</h2>
            <div className="grid-2">{items.map((e) => <ReportCard key={e.key} e={e} onUse={load} />)}</div>
          </section>
        );
      })}
      {hidden > 0 && <p className="muted small">{hidden} more report(s) need a role you do not have.</p>}

      <h2 className="section-title">{d.scope === "all" ? "Recent report activity" : "Your recent reports"}</h2>
      {d.recent.length === 0 ? <p className="muted">No reports generated yet.</p> : (
        <div className="table-wrap">
          <table className="compact" aria-label="Recent report activity">
            <thead><tr><th>When</th>{d.scope === "all" && <th>Who</th>}<th>Report</th></tr></thead>
            <tbody>
              {d.recent.map((r, i) => (
                <tr key={`${r.ts}${i}`}>
                  <td title={fmtDateTime(r.ts)}>{ago(r.ts)}</td>
                  {d.scope === "all" && <td>{r.actor ?? ""}</td>}
                  <td>{recentText(r)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">Scheduled delivery by email is not available yet: it needs the mail relay that platform alerts are also waiting for.</p>
    </>
  );
}
