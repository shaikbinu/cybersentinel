import { useEffect, useState } from "react";
import { api } from "../api";
import { fmtDay } from "../time";
import { ReportAiSummary } from "../components/ReportAiSummary";
import { CSS, Page } from "./DarkWebReport";

// Full security posture report: every area the console monitors, an overall rating, what happens if each issue is
// not fixed and how to fix it, and why continuous monitoring matters. Print or save as PDF from the browser.

interface Item { kind: string; code: string; severity: string; title: string; subject: string | null; steps: string | string[] | null; seen: string | null; impact: string; id?: number; status?: string; area?: string; area_title?: string }
interface Area { key: string; title: string; weight: number; monitored: boolean; sources: string[]; score: number | null; grade: string | null;
  counts: Record<string, number>; incidents: number; impact: string; items: Item[]; more: number }
interface Report {
  generated_at: string; organisation: string[]; overall: { score: number; grade: string; label: string }; areas: Area[]; priorities: Item[];
  totals: Record<string, number>; open_incidents: number; soc: string[];
  monitoring: { alerts_30d: number; incidents_opened_30d: number; incidents_closed_30d: number; mean_hours_to_close: number | null; agents: Record<string, number>; areas_monitored: number; areas: number };
  method: { text: string };
}
const SOURCE: Record<string, string> = { m365: "Microsoft 365", sentinelone: "Endpoint protection (EDR)", wazuh: "Endpoint agents (SIEM)", active_directory: "Active Directory assessment",
  wazuh_vulns: "Vulnerability scanning", fortigate: "Firewall", clear_ndr: "Network detection (NDR)", xposedornot: "Breach monitoring", hibp: "Breach monitoring", hudsonrock: "Infostealer monitoring" };
const AGENT: Record<string, string> = { sentinelone: "endpoint protection agents", wazuh: "monitoring agents" };

function steps(s: Item["steps"]): string[] {
  if (!s) return [];
  return (Array.isArray(s) ? s : String(s).split(/(?<=\.)\s+(?=[A-Z])/)).map((x) => x.trim()).filter(Boolean).slice(0, 6);
}
function first(i: Item): string {
  return steps(i.steps)[0] ?? (i.kind === "incident" ? "Investigate the open incident in the console and close it with a resolution" : "Review the finding in the console");
}
const sevClass = (s: string | null) => `sev-${s ?? "low"}`;
const gradeSev = (g: string | null) => (g === "A" || g === "B" ? "low" : g === "C" ? "medium" : g === "D" ? "high" : g ? "critical" : "medium");

export function PostureReport() {
  const [d, setD] = useState<Report | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Report>("/reports/posture").then(setD).catch((x: Error) => setError(x.message)); }, []);
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!d) return <p className="muted">Preparing the report…</p>;
  const org = d.organisation[0] ?? "your organisation";
  const today = fmtDay(d.generated_at);
  let n = 1;
  const pg = () => `Section ${n++}`;
  const K = "SECURITY POSTURE";
  const issues = d.totals.critical + d.totals.high + d.totals.medium + d.totals.low;
  return (
    <div className="report">
      <style>{CSS}</style>
      <div className="rp-tools no-print"><button type="button" onClick={() => window.print()}>Print / save as PDF</button> <a href="/">Back to the dashboard</a></div>

      <section className="rp-page rp-cover">
        <div className="rp-cover-top"><span>CONFIDENTIAL</span><span>{today.toUpperCase()}</span></div>
        <img className="rp-logo" src="/brand/customer-logo.png" alt="" onError={(x) => { (x.target as HTMLImageElement).style.display = "none"; }} />
        <p className="rp-kicker">SECURITY OPERATIONS</p>
        <h1>SECURITY POSTURE<br />REPORT</h1>
        <div className="rp-rule" />
        <p className="rp-org">{org}</p>
        <p className="rp-org-sub">{d.organisation.join(", ")}</p>
        <div className={`rp-score ${sevClass(gradeSev(d.overall.grade))}`}><strong>{d.overall.score}</strong><span>Security score, grade {d.overall.grade}<br /><b>{d.overall.label}</b></span></div>
        <div className="rp-cover-foot"><div><small>Prepared by</small>Security operations</div><div><small>Prepared for</small>{org}</div><div><small>Date</small>{today}</div></div>
      </section>

      <ReportAiSummary report="posture" kind={K} org={org} />

      <Page kind={K} title="Where you stand" sub={`${issues} open issue(s), ${d.totals.critical} critical and ${d.totals.high} high; ${d.open_incidents} open incident(s).`} org={org} n={pg()}>
        <div className="rp-tiles">
          <div className={sevClass(gradeSev(d.overall.grade))}><strong>{d.overall.score} / 100</strong>Overall score, grade {d.overall.grade} ({d.overall.label})</div>
          <div className="sev-critical"><strong>{d.totals.critical}</strong>Critical issues</div>
          <div className="sev-high"><strong>{d.totals.high}</strong>High issues</div>
          <div className="sev-medium"><strong>{d.totals.medium}</strong>Medium issues</div>
          <div><strong>{d.open_incidents}</strong>Open incidents</div>
          <div><strong>{d.monitoring.areas_monitored} / {d.monitoring.areas}</strong>Areas monitored</div>
        </div>
        <table className="rp-table" aria-label="Rating by area">
          <thead><tr><th>Area</th><th>Score</th><th>Grade</th><th>Critical</th><th>High</th><th>Medium</th><th>Weight</th><th>Monitored by</th></tr></thead>
          <tbody>{d.areas.map((a) => (
            <tr key={a.key}><td><b>{a.title}</b></td><td>{a.score ?? "not monitored"}</td><td><span className={`rp-pill ${sevClass(gradeSev(a.grade))}`}>{a.grade ?? "?"}</span></td>
              <td>{a.counts.critical}</td><td>{a.counts.high}</td><td>{a.counts.medium}</td><td>{a.weight}%</td>
              <td className="small">{a.sources.map((s) => SOURCE[s] ?? s).join(", ") || "no data source connected"}</td></tr>))}</tbody>
        </table>
        <p className="rp-note"><b>How the score is calculated.</b> {d.method.text}</p>
      </Page>

      {d.priorities.length > 0 && (
        <Page kind={K} title="What to fix first" sub="In priority order across every area. The most important fixes are at the top." org={org} n={pg()}>
          <table className="rp-table rp-fix">
            <thead><tr><th>#</th><th>Issue</th><th>Priority</th><th>If not fixed</th><th>First step</th></tr></thead>
            <tbody>{d.priorities.map((i, x) => (
              <tr key={`${i.kind}${i.id ?? ""}${i.code}${i.subject}${x}`}><td>{x + 1}</td>
                <td><b>{i.title}</b><br /><small>{i.area_title}{i.kind === "incident" ? " · open incident" : ""}</small></td>
                <td><span className={`rp-pill ${sevClass(i.severity)}`}>{i.severity.toUpperCase()}</span></td>
                <td className="small">{i.impact}</td><td className="small">{first(i)}</td></tr>))}</tbody>
          </table>
        </Page>
      )}

      {d.areas.map((a) => (
        <Page key={a.key} kind={K} title={a.title} sub={a.monitored ? `Score ${a.score} (grade ${a.grade}): ${a.items.length + a.more} open issue(s).` : "Not monitored: no data source is connected for this area."} org={org} n={pg()}>
          <div className="rp-card">
            <h4>WHAT HAPPENS IF THIS AREA IS NOT ADDRESSED</h4>
            <p>{a.impact}</p>
            {!a.monitored && <><h4>HOW TO FIX IT</h4><p>Connect the data source for this area on the Integrations page so it is checked continuously. Until then its risk is unknown and counts as 50 in the score.</p></>}
          </div>
          {a.monitored && a.items.length === 0 && <p className="rp-note">No open issues in this area. It stays under continuous monitoring.</p>}
          {a.items.map((i, x) => (
            <article key={`${i.kind}${i.id ?? ""}${i.code}${i.subject}${x}`} className="rp-card">
              <div className="rp-card-head"><span className="rp-num">{x + 1}</span><b>{i.title}</b><span className={`rp-pill ${sevClass(i.severity)}`}>{i.severity.toUpperCase()}</span></div>
              <h4>WHAT WE FOUND</h4>
              <p>{i.kind === "incident" ? `Open incident (${i.status ?? "new"})` : "Finding"}{i.code ? ` ${i.code}` : ""}{i.subject ? `, about ${i.subject}` : ""}{i.seen ? `, last seen ${fmtDay(i.seen)}` : ""}.</p>
              <h4>IF NOT FIXED</h4>
              <p>{i.impact}</p>
              <h4>HOW TO FIX IT</h4>
              {steps(i.steps).length ? <ol>{steps(i.steps).map((s) => <li key={s}>{s}</li>)}</ol> : <p>{first(i)}.</p>}
            </article>
          ))}
          {a.more > 0 && <p className="rp-note">And {a.more} more issue(s) of lower priority in this area: see the console for the full list.</p>}
        </Page>
      ))}

      <Page kind={K} title="Monitoring in the last 30 days" org={org} n={pg()}>
        <div className="rp-tiles">
          <div><strong>{d.monitoring.alerts_30d.toLocaleString()}</strong>Security events analysed</div>
          <div><strong>{d.monitoring.incidents_opened_30d}</strong>Incidents opened</div>
          <div><strong>{d.monitoring.incidents_closed_30d}</strong>Incidents resolved</div>
          <div><strong>{d.monitoring.mean_hours_to_close ?? "-"}</strong>Average hours to resolve</div>
          {Object.entries(d.monitoring.agents).map(([k, v]) => <div key={k}><strong>{v}</strong>{AGENT[k] ?? `${k} agents`}</div>)}
        </div>
        <h3>Why regular SOC monitoring matters</h3>
        <ol className="rp-next">{d.soc.map((s) => <li key={s}>{s}</li>)}</ol>
      </Page>

      <Page kind={K} title="Next steps" org={org} n={pg()}>
        <ol className="rp-next">
          <li>Work through "What to fix first" from the top; critical and high items within the week.</li>
          {d.areas.filter((a) => !a.monitored).map((a) => <li key={a.key}>Connect monitoring for {a.title.toLowerCase()}, which is not covered today.</li>)}
          <li>Review open incidents daily and close each with a resolution, so the record shows what was done.</li>
          <li>Re-run this report monthly; the score shows whether the posture is improving.</li>
        </ol>
      </Page>
    </div>
  );
}
