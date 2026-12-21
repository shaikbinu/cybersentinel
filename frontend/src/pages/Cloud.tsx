import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Cloud pages: Microsoft Azure and Oracle Cloud. Both show the last read-only check of the account: security score,
// open recommendations, protection switched on or off, active security alerts, cost by service and savings.
// The API returns the same shape for both clouds (backend/cybersentinel/cloud.py).

interface Account { id: string; name: string; state: string }
interface Score { percent: number | null; label: string | null; current: number | null; max: number | null }
interface Control { name: string; current: number; max: number; unhealthy: number }
interface Rec { name: string; severity: string; resources: number; accounts: string[] }
interface Plan { account: string; name: string; on: boolean; tier: string }
interface CloudAlert { id: string; title: string; severity: string; status: string; time: string; resource: string | null; account: string | null; url: string | null; description: string | null }
interface Cost { currency: string | null; month_to_date: number; last_month: number | null; by_service: { name: string; amount: number }[] }
interface Saving { title: string; impact: string | null; resource: string | null; account: string | null; saving: number | null; currency: string | null; period: string }
interface Snapshot {
  accounts: Account[]; score: Score | null; controls: Control[] | null; recommendations: Rec[] | null;
  rec_counts?: Record<string, number>; plans: Plan[] | null; alerts: CloudAlert[] | null; cost: Cost | null;
  savings: Saving[] | null; missing: string[]; stale: string[]; checked_at: string;
}
interface Summary {
  provider: string; label: string; configured: boolean; enabled?: boolean; last_success?: string | null;
  last_error?: string | null; snapshot?: Snapshot | null; history?: { d: string; p: number }[];
}

interface Words {
  path: string; title: string; intro: string; integration: string; setup: string; account: string; accounts: string;
  score: string; alerts: string; alertsEmpty: string; recs: string; plans: string; savings: string; savingPeriod: string;
}

const AZURE: Words = {
  path: "azure", title: "Microsoft Azure", integration: "Microsoft Azure",
  intro: "Defender for Cloud and cost data of your Azure subscriptions, read every few hours with a read-only app. Nothing is changed in Azure.",
  setup: "Give the app the roles Reader, Security Reader and Cost Management Reader on each subscription, then approve its internet access (login.microsoftonline.com and management.azure.com).",
  account: "Subscription", accounts: "Subscriptions", score: "Secure score", alerts: "Security alerts",
  alertsEmpty: "No active Defender for Cloud alerts in the last 30 days. Alerts need a paid Defender plan on the subscription.",
  recs: "Defender for Cloud recommendations", plans: "Defender plans", savings: "Azure Advisor savings", savingPeriod: "a year",
};
const ORACLE: Words = {
  path: "oracle", title: "Oracle Cloud", integration: "Oracle Cloud (OCI)",
  intro: "Cloud Guard and cost data of your Oracle Cloud tenancy, read every few hours with a read-only API key. Nothing is changed in Oracle Cloud.",
  setup: "Create a read-only user with an API key and the policy shown on the card, then approve internet access to the four Oracle hosts of your region.",
  account: "Tenancy", accounts: "Tenancy", score: "Security score", alerts: "Threat and activity problems",
  alertsEmpty: "No active threat or activity problems in Cloud Guard.",
  recs: "Cloud Guard configuration problems", plans: "Cloud Guard", savings: "Cloud Advisor savings", savingPeriod: "a month",
};

function money(amount: number | null | undefined, currency: string | null | undefined): string {
  if (amount === null || amount === undefined) return "n/a";
  try {
    const digits = amount >= 1000 ? 0 : 2;
    return new Intl.NumberFormat("en", { style: "currency", currency: currency || "USD", minimumFractionDigits: digits, maximumFractionDigits: digits }).format(amount);
  } catch {
    return `${amount.toFixed(2)} ${currency ?? ""}`.trim();
  }
}

function CloudPage({ w }: { w: Words }) {
  const { me } = useAuth();
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Summary>(`/cloud/${w.path}/summary`).then(setD).catch((x: Error) => setError(x.message)); }, [w.path]);
  const s = d?.snapshot ?? null;
  const alerts = s?.alerts ?? [];
  const recs = s?.recommendations ?? [];
  const plans = s?.plans ?? [];
  const controls = s?.controls ?? [];
  const savings = s?.savings ?? [];
  const cost = s?.cost ?? null;
  const high = recs.filter((r) => r.severity === "high" || r.severity === "critical").length;
  const totalSaving = savings.reduce((n, x) => n + (x.saving ?? 0), 0);
  const savingCurrency = savings.find((x) => x.currency)?.currency ?? cost?.currency;
  const history = d?.history ?? [];
  const first = history.length > 1 ? history[0] : null;
  const pct = s?.score?.percent ?? null;
  const change = first && pct !== null ? Math.round((pct - first.p) * 10) / 10 : null;
  const top = Math.max(1, ...(cost?.by_service ?? []).map((x) => x.amount));
  const planAccounts = [...new Set(plans.map((p) => p.account))];
  return (
    <>
      <h1>{w.title}</h1>
      <p className="muted small">{w.intro}</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && !d.configured && (
        <div className="card empty">
          <p>Not set up yet. Add <strong>{w.integration}</strong> on the Integrations page. {w.setup}</p>
          {can(me, "connectors.manage") && <Link className="btn-link" to="/integrations">Integrations</Link>}
        </div>
      )}
      {d?.configured && d.enabled === false && <p className="muted">This integration is switched off on the Integrations page. The figures below are from its last check.</p>}
      {d?.configured && d.last_error && <p role="alert" className="error">Last check failed: {d.last_error}</p>}
      {d?.configured && !s && !d.last_error && <p className="muted">Waiting for the first check (it runs within a few minutes once internet access is approved).</p>}
      {s && (
        <>
          <p className="muted small">Checked {ago(s.checked_at)} ({fmtDateTime(s.checked_at)}).</p>
          <div className="kpis" aria-label={`${w.title} summary`}>
            <div className="kpi"><span className="kpi-label">{w.score}</span>
              <span className="kpi-value">{pct !== null ? `${pct}%` : "n/a"}</span>
              <span className="kpi-sub">{s.score?.label ? `${s.score.label}. ` : ""}{change !== null ? `${change >= 0 ? "+" : ""}${change} since ${first?.d}` : "100% is best"}</span></div>
            <div className={`kpi${alerts.length ? "" : " kpi-off"}`}><span className="kpi-label">Active alerts</span><span className="kpi-value">{alerts.length}</span>
              <span className="kpi-sub">{alerts.filter((a) => a.severity === "high" || a.severity === "critical").length} high</span></div>
            <div className={`kpi${recs.length ? "" : " kpi-off"}`}><span className="kpi-label">Open recommendations</span><span className="kpi-value">{recs.length}</span>
              <span className="kpi-sub">{high} high severity</span></div>
            <div className="kpi"><span className="kpi-label">Cost this month</span><span className="kpi-value">{cost ? money(cost.month_to_date, cost.currency) : "n/a"}</span>
              <span className="kpi-sub">{cost && cost.last_month !== null ? `last month ${money(cost.last_month, cost.currency)}` : "so far"}</span></div>
            <div className={`kpi${totalSaving ? "" : " kpi-off"}`}><span className="kpi-label">Possible savings</span><span className="kpi-value">{totalSaving ? money(totalSaving, savingCurrency) : savings.length}</span>
              <span className="kpi-sub">{totalSaving ? `${w.savingPeriod}, ${savings.length} recommendation(s)` : "recommendation(s)"}</span></div>
          </div>

          {(s.missing.length > 0 || s.stale.length > 0) && (
            <section className="card" aria-label="Parts not read">
              <h2 className="section-title">Not read in the last check</h2>
              {s.stale.length > 0 && <p className="muted small">Showing the previous values for: {s.stale.join(", ")}.</p>}
              <ul className="plain small">{s.missing.map((m) => <li key={m}>{m}</li>)}</ul>
            </section>
          )}

          <section className="card" aria-label={w.alerts}>
            <h2 className="section-title">{w.alerts}</h2>
            {alerts.length === 0 ? <p className="muted">{s.alerts === null ? "Could not be read." : w.alertsEmpty}</p> : (
              <div className="table-wrap">
                <table aria-label={`${w.title} alerts`} className="compact">
                  <thead><tr><th>Severity</th><th>Alert</th><th>Resource</th><th>{w.account === "Tenancy" ? "Region" : w.account}</th><th>When</th></tr></thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.id}>
                        <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                        <td>{a.url ? <a href={a.url} target="_blank" rel="noreferrer">{a.title}</a> : a.title}
                          {a.description && <div className="muted small">{a.description}</div>}</td>
                        <td className="mono small">{a.resource ?? ""}</td>
                        <td className="small">{a.account ?? ""}</td>
                        <td className="small" title={fmtDateTime(a.time)}>{ago(a.time)}{a.status !== "active" ? `, ${a.status}` : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card" aria-label={w.recs}>
            <div className="row-between">
              <h2 className="section-title">{w.recs}</h2>
              <span className="muted small">worst first{recs.length >= 60 ? ", first 60" : ""}</span>
            </div>
            {recs.length === 0 ? <p className="muted">{s.recommendations === null ? "Could not be read." : "Nothing open."}</p> : (
              <div className="table-wrap">
                <table aria-label={`${w.title} recommendations`} className="compact">
                  <thead><tr><th>Severity</th><th>What to fix</th><th>Resources</th><th>Where</th></tr></thead>
                  <tbody>
                    {recs.map((r) => (
                      <tr key={r.name}>
                        <td><span className={`sev sev-${r.severity}`}>{r.severity}</span></td>
                        <td>{r.name}</td><td>{r.resources}</td>
                        <td className="small">{r.accounts.slice(0, 3).join(", ")}{r.accounts.length > 3 ? ` and ${r.accounts.length - 3} more` : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <div className="grid-2">
            {controls.length > 0 && (
              <section className="card" aria-label="Score by control">
                <h2 className="section-title">Where the score is lost</h2>
                <div className="table-wrap">
                  <table aria-label="Score controls" className="compact">
                    <thead><tr><th>Control</th><th>Points</th><th>Unhealthy resources</th></tr></thead>
                    <tbody>{controls.map((c) => <tr key={c.name}><td>{c.name}</td><td>{c.current} of {c.max}</td><td>{c.unhealthy}</td></tr>)}</tbody>
                  </table>
                </div>
              </section>
            )}
            <section className="card" aria-label={w.plans}>
              <h2 className="section-title">{w.plans}</h2>
              {plans.length === 0 ? <p className="muted">{s.plans === null ? "Could not be read." : "None reported."}</p> : planAccounts.map((acc) => (
                <div key={acc} style={{ marginBottom: "0.6rem" }}>
                  <div className="small"><strong>{acc}</strong></div>
                  <div>{plans.filter((p) => p.account === acc).map((p) => (
                    <span key={p.name} className={`chip ${p.on ? "good" : "warn"}`} title={p.tier} style={{ marginRight: "0.3rem" }}>{p.name}: {p.on ? "on" : "off"}</span>
                  ))}</div>
                </div>
              ))}
            </section>
            <section className="card" aria-label="Cost by service">
              <h2 className="section-title">Cost by service, this month</h2>
              {!cost ? <p className="muted">Could not be read.</p> : cost.by_service.length === 0 ? <p className="muted">No cost recorded this month.</p> : (
                <div className="table-wrap">
                  <table aria-label="Cost by service" className="compact">
                    <thead><tr><th>Service</th><th>Cost</th><th aria-label="Share" /></tr></thead>
                    <tbody>{cost.by_service.map((x) => (
                      <tr key={x.name}><td>{x.name}</td><td>{money(x.amount, cost.currency)}</td>
                        <td style={{ width: "40%" }}><div style={{ height: "0.5rem", width: `${Math.max(2, Math.round((x.amount / top) * 100))}%`, background: "currentColor", opacity: 0.35, borderRadius: "0.25rem" }} /></td></tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
            </section>
            <section className="card" aria-label={w.savings}>
              <h2 className="section-title">{w.savings}</h2>
              {savings.length === 0 ? <p className="muted">{s.savings === null ? "Could not be read." : "No saving recommendations."}</p> : (
                <div className="table-wrap">
                  <table aria-label="Savings" className="compact">
                    <thead><tr><th>Recommendation</th><th>Resource</th><th>Saving {w.savingPeriod}</th></tr></thead>
                    <tbody>{savings.map((x, i) => (
                      <tr key={`${x.title}-${x.resource}-${i}`}><td>{x.title}{x.impact && <> <span className={`chip ${x.impact === "high" || x.impact === "critical" ? "warn" : ""}`}>{x.impact}</span></>}</td>
                        <td className="mono small">{x.resource ?? ""}</td><td>{x.saving ? money(x.saving, x.currency ?? cost?.currency) : ""}</td></tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
            </section>
          </div>

          <section className="card" aria-label={w.accounts}>
            <h2 className="section-title">{w.accounts}</h2>
            <div className="table-wrap">
              <table aria-label={`${w.title} accounts`} className="compact">
                <thead><tr><th>{w.account}</th><th>ID</th><th>State</th></tr></thead>
                <tbody>{s.accounts.map((a) => <tr key={a.id}><td>{a.name}</td><td className="mono small">{a.id}</td>
                  <td><span className={`chip ${a.state === "Enabled" || a.state === "Cloud Guard on" ? "good" : a.state === "Cloud Guard off" ? "warn" : ""}`}>{a.state}</span></td></tr>)}</tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </>
  );
}

export function CloudAzure() {
  return <CloudPage w={AZURE} />;
}

export function CloudOracle() {
  return <CloudPage w={ORACLE} />;
}
