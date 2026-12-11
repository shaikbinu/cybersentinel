import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { fmtDay } from "../time";
import { ReportAiSummary } from "../components/ReportAiSummary";
import { CSS, Page } from "./DarkWebReport";

// SOC activity report for a period: incidents opened and resolved, time to resolve, verdicts, the rules, assets,
// addresses and ATT&CK techniques behind them, and the daily trend. Print or save as PDF from the browser.

interface Named { name: string; count: number }
interface Row { id: number; code: string | null; title: string; severity: string; status: string; verdict: string | null; subject: string | null;
  created_at: string; closed_at: string | null; resolution: string | null }
export interface Activity {
  generated_at: string; days: number; since: string; until: string; organisation: string[];
  totals: { alerts: number; opened: number; closed: number; open_now: number; opened_still_open: number; handled_auto: number; false_positive: number;
    mean_hours_to_close: number | null; median_hours_to_close: number | null; truncated: boolean };
  severity: Record<string, number>; verdicts: Record<string, number>;
  rules: { code: string; title: string; count: number }[]; assets: Named[]; addresses: Named[]; mitre: Named[];
  daily: { day: string; opened: number; closed: number }[]; incidents: Row[]; more: number;
}

const PERIODS = [7, 30, 90];
const VERDICT: Record<string, string> = {
  confirmed: "Confirmed malicious", likely: "Likely malicious", check: "Needs checking", patch: "Patch needed",
  expected: "Expected activity", false_positive: "False positive", none: "No verdict",
};
const STATUS: Record<string, string> = { new: "New", acknowledged: "Acknowledged", investigating: "Investigating", resolved: "Resolved", false_positive: "False positive" };
const hrs = (h: number | null) => (h === null ? "-" : h < 48 ? `${h} h` : `${Math.round(h / 24)} days`);

function Trend({ daily }: { daily: Activity["daily"] }) {
  const W = 640, H = 120, pad = 18;
  const max = Math.max(1, ...daily.map((d) => Math.max(d.opened, d.closed)));
  const bw = (W - pad) / Math.max(daily.length, 1);
  const y = (v: number) => H - pad - (v / max) * (H - pad * 2);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Incidents opened and resolved per day">
      <line x1={pad} x2={W} y1={H - pad} y2={H - pad} stroke="#d6dce5" />
      {daily.map((d, i) => (
        <g key={d.day}>
          <rect x={pad + i * bw + bw * 0.12} width={bw * 0.36} y={y(d.opened)} height={H - pad - y(d.opened)} fill="#c2410c"><title>{`${d.day}: ${d.opened} opened`}</title></rect>
          <rect x={pad + i * bw + bw * 0.52} width={bw * 0.36} y={y(d.closed)} height={H - pad - y(d.closed)} fill="#15803d"><title>{`${d.day}: ${d.closed} resolved`}</title></rect>
        </g>
      ))}
      <text x={pad} y={10} fontSize="9" fill="#6b778a">{max}</text>
      <text x={pad} y={H - 4} fontSize="9" fill="#6b778a">{fmtDay(daily[0]?.day ?? new Date())}</text>
      <text x={W} y={H - 4} fontSize="9" fill="#6b778a" textAnchor="end">{fmtDay(daily[daily.length - 1]?.day ?? new Date())}</text>
    </svg>
  );
}

function TopTable({ label, rows, head }: { label: string; rows: Named[]; head: string }) {
  if (!rows.length) return <p className="rp-note">{label}: none in this period.</p>;
  return (
    <table className="rp-table" aria-label={label}>
      <thead><tr><th>{head}</th><th>Incidents</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.name}><td className="mono">{r.name}</td><td>{r.count}</td></tr>)}</tbody>
    </table>
  );
}

export function ActivityReport() {
  const [params, setParams] = useSearchParams();
  const asked = Number(params.get("days"));
  const days = PERIODS.includes(asked) ? asked : 30;
  const [d, setD] = useState<Activity | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setD(null);
    api<Activity>(`/reports/activity?days=${days}`).then(setD).catch((x: Error) => setError(x.message));
  }, [days]);
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!d) return <p className="muted">Preparing the report…</p>;

  const org = d.organisation[0] ?? "your organisation";
  const t = d.totals;
  const period = `${fmtDay(d.since)} to ${fmtDay(d.until)}`;
  const K = "SOC ACTIVITY";
  let n = 1;
  const pg = () => `Section ${n++}`;
  const verdicts = Object.entries(d.verdicts);
  return (
    <div className="report">
      <style>{CSS}</style>
      <div className="rp-tools no-print">
        <button type="button" onClick={() => window.print()}>Print / save as PDF</button>
        <label>Period <select aria-label="Period" value={days} onChange={(e) => setParams({ days: e.target.value })}>
          {PERIODS.map((p) => <option key={p} value={p}>Last {p} days</option>)}
        </select></label>
        <a href="/reports">Back to Reports</a>
      </div>

      <section className="rp-page rp-cover">
        <div className="rp-cover-top"><span>CONFIDENTIAL</span><span>{fmtDay(d.generated_at).toUpperCase()}</span></div>
        <img className="rp-logo" src="/brand/customer-logo.png" alt="" onError={(x) => { (x.target as HTMLImageElement).style.display = "none"; }} />
        <p className="rp-kicker">SECURITY OPERATIONS</p>
        <h1>SOC ACTIVITY<br />REPORT</h1>
        <div className="rp-rule" />
        <p className="rp-org">{org}</p>
        <p className="rp-org-sub">Last {d.days} days · {period}</p>
        <div className="rp-score"><strong>{t.opened}</strong><span>Incidents opened<br /><b>{t.closed} resolved · {t.open_now} open now</b></span></div>
        <div className="rp-cover-foot"><div><small>Prepared by</small>Security operations</div><div><small>Prepared for</small>{org}</div><div><small>Period</small>{period}</div></div>
      </section>

      <ReportAiSummary report="activity" days={d.days} kind={K} org={org} />

      <Page kind={K} title="Summary" sub={`What the security operations handled in the last ${d.days} days.`} org={org} n={pg()}>
        <div className="rp-tiles">
          <div><strong>{t.alerts.toLocaleString()}</strong>Security events analysed</div>
          <div><strong>{t.opened}</strong>Incidents opened</div>
          <div><strong>{t.closed}</strong>Incidents resolved</div>
          <div><strong>{hrs(t.median_hours_to_close)}</strong>Median time to resolve (mean {hrs(t.mean_hours_to_close)})</div>
          <div><strong>{t.handled_auto}</strong>Handled automatically (expected or no action needed)</div>
          <div><strong>{t.false_positive}</strong>Closed as false positive</div>
          <div className="sev-critical"><strong>{d.severity.critical}</strong>Critical opened</div>
          <div className="sev-high"><strong>{d.severity.high}</strong>High opened</div>
          <div><strong>{t.open_now}</strong>Open now, needing action</div>
        </div>
        <h3>Daily trend</h3>
        {d.daily.length > 0 && <Trend daily={d.daily} />}
        <p className="rp-note"><span className="sev-high">■</span> opened <span className="sev-low">■</span> resolved</p>
        {verdicts.length > 0 && (
          <table className="rp-table" aria-label="Verdicts">
            <thead><tr><th>Verdict on incidents opened</th><th>Incidents</th></tr></thead>
            <tbody>{verdicts.map(([k, v]) => <tr key={k}><td>{VERDICT[k] ?? k}</td><td>{v}</td></tr>)}</tbody>
          </table>
        )}
        {t.truncated && <p className="rp-note">Very large period: the figures cover the most recent 20,000 incidents.</p>}
      </Page>

      <Page kind={K} title="What caused the incidents" sub="The detections, assets, addresses and ATT&CK techniques seen most often." org={org} n={pg()}>
        {d.rules.length === 0 ? <p className="rp-note">No incidents in this period.</p> : (
          <table className="rp-table" aria-label="Top detections">
            <thead><tr><th>Detection</th><th>Example</th><th>Incidents</th></tr></thead>
            <tbody>{d.rules.map((r) => <tr key={r.code}><td className="mono">{r.code}</td><td>{r.title}</td><td>{r.count}</td></tr>)}</tbody>
          </table>
        )}
        <div className="rp-cols">
          <TopTable label="Top assets and accounts" head="Asset or account" rows={d.assets} />
          <TopTable label="Top source addresses" head="Address" rows={d.addresses} />
          <TopTable label="Top ATT&CK techniques" head="Technique" rows={d.mitre} />
        </div>
      </Page>

      <Page kind={K} title="Incidents in the period" sub={`Highest severity first${d.more ? `; the ${d.more} lower-priority incident(s) not listed are in the Incidents CSV export` : ""}.`} org={org} n={pg()}>
        {d.incidents.length === 0 ? <p className="rp-note">No incidents were opened in this period.</p> : (
          <table className="rp-table" aria-label="Incidents in the period">
            <thead><tr><th>#</th><th>Incident</th><th>Severity</th><th>Status</th><th>Opened</th><th>Resolved</th></tr></thead>
            <tbody>{d.incidents.map((i) => (
              <tr key={i.id}><td>{i.id}</td>
                <td><b>{i.title}</b><br /><small>{[i.code, i.subject, i.verdict ? VERDICT[i.verdict] ?? i.verdict : null].filter(Boolean).join(" · ")}</small>
                  {i.resolution && <><br /><small>Resolution: {i.resolution}</small></>}</td>
                <td><span className={`rp-pill sev-${i.severity}`}>{i.severity.toUpperCase()}</span></td>
                <td>{STATUS[i.status] ?? i.status}</td><td>{fmtDay(i.created_at)}</td><td>{i.closed_at ? fmtDay(i.closed_at) : "-"}</td></tr>))}</tbody>
          </table>
        )}
        <p className="rp-note"><b>How the figures are calculated.</b> Incidents opened = created in the period; resolved = closed (resolved or false
          positive) in the period, whenever opened. Time to resolve runs from opening to closing. Assets, addresses and techniques
          count incidents opened in the period. Security events are alerts received from the connected sources.</p>
      </Page>
    </div>
  );
}
