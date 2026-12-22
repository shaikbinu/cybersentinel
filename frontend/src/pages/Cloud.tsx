import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { Sparkline } from "../components/CommandCenter";
import { ago, fmtDateTime } from "../time";
import "../cloud.css";

// Cloud dashboards: Microsoft Azure and Oracle Cloud. Both show the last read-only check of the account. Security
// comes first (score, alerts, what to fix, protection switched on or off), then cost and savings.
// The API returns the same shape for both clouds (backend/cybersentinel/cloud.py).

interface Account { id: string; name: string; state: string }
interface Score { percent: number | null; label: string | null; current: number | null; max: number | null }
interface Control { name: string; current: number; max: number; unhealthy: number }
interface Rec { name: string; severity: string; resources: number; accounts: string[] }
interface Plan { account: string; name: string; on: boolean; tier: string }
interface CloudAlert { id: string; title: string; severity: string; status: string; time: string; resource: string | null; account: string | null; url: string | null; description: string | null }
interface Day { d: string; amount: number }
interface Cost { currency: string | null; month_to_date: number; last_month: number | null; by_service: { name: string; amount: number }[]; daily?: Day[] | null }
interface Saving { title: string; impact: string | null; resource: string | null; detail?: string | null; account: string | null; saving: number | null; currency: string | null; period: string }
// Checks that need no paid plan (Azure): absent from a snapshot taken before they existed, and from Oracle Cloud.
interface Exposed { vm: string; ip: string; ports: string[]; account: string }
interface OpenRule { nsg: string; rule: string; ports: string[]; account: string; attached: number }
interface Network { exposed: Exposed[]; rules: OpenRule[]; nsgs: number; public: number }
interface Policy {
  resources: number; policies: number;
  assignments: { name: string; resources: number; policies: number; account: string }[] | null;   // Azure only
  standards: { name: string; state: string; passed: number | null; failed: number; account: string }[];
}
interface Activity { time: string; what: string; severity: string; caller: string; ip: string | null; resource: string | null; account: string }
interface Attack { kind: string; severity: string; subject: string; time: string; count: number; title: string; detail: string }
interface Signins { available: boolean; why: string | null; failed: number; users: number; attacks: Attack[] }
interface Snapshot {
  accounts: Account[]; score: Score | null; controls: Control[] | null; recommendations: Rec[] | null;
  plans: Plan[] | null; alerts: CloudAlert[] | null; cost: Cost | null;
  savings: Saving[] | null; missing: string[]; stale: string[]; checked_at: string;
  network?: Network | null; policy?: Policy | null; activity?: Activity[] | null; signins?: Signins | null;
  unavailable?: Record<string, string>;   // parts this cloud does not offer to this account, with the reason
}
interface Summary {
  provider: string; label: string; configured: boolean; enabled?: boolean; last_success?: string | null;
  last_error?: string | null; snapshot?: Snapshot | null; history?: { d: string; p: number }[];
}

interface Words {
  path: string; title: string; intro: string; integration: string; setup: string; account: string;
  score: string; alerts: string; alertsEmpty: string; recs: string; plans: string; savings: string; savingPeriod: string;
  points: string; signinHours: number;
}

const AZURE: Words = {
  path: "azure", title: "Microsoft Azure", integration: "Microsoft Azure",
  intro: "Internet exposure, risky changes, sign-in attacks, Defender for Cloud and cost of your Azure subscriptions, read every few hours with a read-only app. Nothing is changed in Azure.",
  setup: "Give the app the roles Reader, Security Reader and Cost Management Reader on each subscription, then approve its internet access (login.microsoftonline.com, management.azure.com and graph.microsoft.com).",
  account: "Subscription", score: "Secure score", alerts: "Security alerts",
  alertsEmpty: "Alerts need a paid Defender plan on the subscription.",
  recs: "Defender for Cloud recommendations", plans: "Defender plans", savings: "Azure Advisor savings", savingPeriod: "a year",
  points: "points", signinHours: 24,
};
const AWS: Words = {
  path: "aws", title: "Amazon Web Services", integration: "Amazon Web Services",
  intro: "Internet exposure, risky changes, console sign-in attacks, Security Hub, GuardDuty and cost of your AWS account, read every few hours with a read-only access key. Nothing is changed in AWS.",
  setup: "Create an IAM user with the policies SecurityAudit and AWSBillingReadOnlyAccess and an access key, then approve internet access to the AWS hosts of your regions.",
  account: "Account", score: "Security Hub score", alerts: "GuardDuty findings",
  alertsEmpty: "GuardDuty reports SSH and RDP brute force, malware and stolen-key use in the regions where it is switched on.",
  recs: "Security Hub failed controls", plans: "Basic protection", savings: "Cost Optimization Hub savings", savingPeriod: "a month",
  points: "controls pass", signinHours: 48,
};
const GOOGLE: Words = {
  path: "google", title: "Google Cloud", integration: "Google Cloud",
  intro: "Internet exposure, risky changes, Security Command Center findings and cost of your Google Cloud projects, read every few hours with a read-only service account. Nothing is changed in Google Cloud.",
  setup: "Create a service account with the read-only roles shown on the card and a JSON key, then approve internet access to the seven googleapis.com hosts.",
  account: "Project", score: "Security score", alerts: "Threat findings",
  alertsEmpty: "Threat findings such as SSH brute force need the Premium tier of Security Command Center.",
  recs: "Security Command Center findings", plans: "Security Command Center", savings: "Recommender savings", savingPeriod: "a month",
  points: "points", signinHours: 24,
};
const ORACLE: Words = {
  path: "oracle", title: "Oracle Cloud", integration: "Oracle Cloud (OCI)",
  intro: "Cloud Guard and cost data of your Oracle Cloud tenancy, read every few hours with a read-only API key. Nothing is changed in Oracle Cloud.",
  setup: "Create a read-only user with an API key and the policy shown on the card, then approve internet access to the four Oracle hosts of your region.",
  account: "Tenancy", score: "Security score", alerts: "Threat and activity problems",
  alertsEmpty: "Cloud Guard reports no threat or activity problem.",
  recs: "Cloud Guard configuration problems", plans: "Cloud Guard", savings: "Cloud Advisor savings", savingPeriod: "a month",
  points: "points", signinHours: 24,
};

const SEVS = ["critical", "high", "medium", "low"];

function money(amount: number | null | undefined, currency: string | null | undefined): string {
  if (amount === null || amount === undefined) return "n/a";
  try {
    const digits = Math.abs(amount) >= 1000 ? 0 : 2;
    return new Intl.NumberFormat("en", { style: "currency", currency: currency || "USD", minimumFractionDigits: digits, maximumFractionDigits: digits }).format(amount);
  } catch {
    return `${amount.toFixed(2)} ${currency ?? ""}`.trim();
  }
}

function tone(p: number | null): string {
  return p === null ? "tone-off" : p >= 70 ? "tone-good" : p >= 40 ? "tone-warn" : "tone-bad";
}

function verdict(p: number | null): string {
  return p === null ? "No score yet" : p >= 70 ? "Good" : p >= 40 ? "Needs work" : "At risk";
}

function ScoreRing({ pct, label }: { pct: number | null; label: string }) {
  const R = 56, C = 2 * Math.PI * R;
  const p = pct === null ? 0 : Math.max(0, Math.min(100, pct));
  return (
    <svg className="cl-ring" viewBox="0 0 138 138" role="img" aria-label={pct === null ? `${label}: no score yet` : `${label}: ${pct}%`}>
      <circle cx="69" cy="69" r={R} className="cl-ring-track" />
      {pct !== null && <circle cx="69" cy="69" r={R} className="cl-ring-value" strokeDasharray={`${((C * p) / 100).toFixed(1)} ${C.toFixed(1)}`} transform="rotate(-90 69 69)" />}
      <text x="69" y="72" textAnchor="middle" className="cl-ring-num">{pct === null ? "n/a" : `${pct}%`}</text>
      <text x="69" y="90" textAnchor="middle" className="cl-ring-sub">100% is best</text>
    </svg>
  );
}

// Cost per day: this month against last month, one bar a day.
function CostDays({ days, month, currency }: { days: Day[]; month: string; currency: string | null }) {
  const W = 640, H = 170, L = 46, B = 22, T = 8;
  const max = Math.max(1, ...days.map((p) => p.amount));
  const step = (W - L) / Math.max(1, days.length);
  const bw = Math.max(2, Math.min(16, step - 2));
  const y = (v: number) => T + (H - T - B) * (1 - v / max);
  return (
    <figure className="trend cl-days" aria-label="Cost per day">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Cost per day, this month and last month">
        {[0, max / 2, max].map((t) => (
          <g key={t}>
            <line x1={L} x2={W} y1={y(t)} y2={y(t)} className="grid" />
            <text x={L - 6} y={y(t) + 4} textAnchor="end" className="axis">{Math.round(t)}</text>
          </g>
        ))}
        {days.map((p, i) => {
          const x = L + i * step + (step - bw) / 2;
          return (
            <g key={p.d}>
              <title>{`${p.d}: ${money(p.amount, currency)}`}</title>
              <rect x={x} y={y(p.amount)} width={bw} height={Math.max(0, y(0) - y(p.amount))} rx={2} className={p.d.startsWith(month) ? "d-now" : "d-prev"} />
              {(p.d.endsWith("-01") || p.d.endsWith("-15")) && <text x={x + bw / 2} y={H - 6} textAnchor="middle" className="axis">{p.d.slice(5)}</text>}
            </g>
          );
        })}
      </svg>
      <figcaption className="legend small">
        <span><i className="sw d-now" /> This month</span>
        <span><i className="sw d-prev" /> Last month</span>
      </figcaption>
    </figure>
  );
}

function CloudPage({ w }: { w: Words }) {
  const { me } = useAuth();
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [sev, setSev] = useState("all");
  useEffect(() => { api<Summary>(`/cloud/${w.path}/summary`).then(setD).catch((x: Error) => setError(x.message)); }, [w.path]);
  const s = d?.snapshot ?? null;
  const alerts = s?.alerts ?? [];
  const recs = s?.recommendations ?? [];
  const plans = s?.plans ?? [];
  const savings = s?.savings ?? [];
  const cost = s?.cost ?? null;
  const cur = cost?.currency ?? savings.find((x) => x.currency)?.currency ?? null;
  const na = s?.unavailable ?? {};      // why a part is not offered to this account, shown in its own panel

  // security
  const pct = s?.score?.percent ?? null;
  const history = d?.history ?? [];
  const first = history.length > 1 ? history[0] : null;
  const change = first && pct !== null ? Math.round((pct - first.p) * 10) / 10 : null;
  const bySev = SEVS.map((k) => ({ k, n: recs.filter((r) => r.severity === k).length })).filter((x) => x.n > 0);
  const high = recs.filter((r) => r.severity === "high" || r.severity === "critical");
  const highAlerts = alerts.filter((a) => a.severity === "high" || a.severity === "critical").length;
  const off = plans.filter((p) => !p.on);
  const gains = (s?.controls ?? []).map((c) => ({ ...c, gain: Math.round((c.max - c.current) * 10) / 10 })).filter((c) => c.gain > 0).sort((a, b) => b.gain - a.gain);
  const shown = sev === "all" ? recs : recs.filter((r) => r.severity === sev);
  const maxRes = Math.max(1, ...recs.map((r) => r.resources));
  const planAccounts = [...new Set(plans.map((p) => p.account))];

  // threats and exposure
  const net = s?.network;
  const exposed = net?.exposed ?? [];
  const sign = s?.signins;
  const attacks = sign?.attacks ?? [];
  const activity = s?.activity ?? [];
  const risky = activity.filter((e) => e.severity === "high" || e.severity === "medium");
  const pol = s?.policy;
  const maxPolicy = Math.max(1, ...(pol?.assignments ?? []).map((a) => a.resources));
  const threat = alerts.length + high.length + exposed.length + attacks.length > 0;

  // cost
  const month = (s?.checked_at ?? "").slice(0, 7);
  const days = cost?.daily ?? [];
  const day = s ? new Date(s.checked_at).getUTCDate() : 0;
  const inMonth = s ? new Date(Date.UTC(Number(month.slice(0, 4)), Number(month.slice(5, 7)), 0)).getUTCDate() : 30;
  const forecast = cost && day >= 3 ? (cost.month_to_date / day) * inMonth : null;
  const delta = forecast !== null && cost?.last_month ? Math.round(((forecast - cost.last_month) / cost.last_month) * 100) : null;
  const totalService = (cost?.by_service ?? []).reduce((n, x) => n + x.amount, 0) || 1;
  const topService = Math.max(1, ...(cost?.by_service ?? []).map((x) => x.amount));
  const totalSaving = savings.reduce((n, x) => n + (x.saving ?? 0), 0);
  const groups = [...new Set(savings.map((x) => x.title))].map((title) => {
    const items = savings.filter((x) => x.title === title);
    return { title, items, total: items.reduce((n, x) => n + (x.saving ?? 0), 0) };
  }).sort((a, b) => b.total - a.total);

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
          <div className="cl-head">
            <p className="muted small">Checked {ago(s.checked_at)} ({fmtDateTime(s.checked_at)})</p>
            <div className="cl-accounts" aria-label={`${w.account} list`}>
              {s.accounts.map((a) => (
                <span key={a.id} className={`chip ${a.state === "Enabled" || a.state === "Cloud Guard on" ? "good" : a.state === "Cloud Guard off" ? "bad" : "idle"}`} title={a.id}>{a.name}: {a.state}</span>
              ))}
            </div>
          </div>

          <div className="cl-hero" aria-label={`${w.title} summary`}>
            <section className={`cl-panel ${tone(pct)}`} aria-label={w.score}>
              <h2>{w.score}</h2>
              <div className="cl-score">
                <ScoreRing pct={pct} label={w.score} />
                <div className="cl-score-side">
                  <span className="cl-verdict">{pct === null && na.score ? "Not available" : s.score?.label ?? verdict(pct)}</span>
                  {s.score?.current !== null && s.score?.current !== undefined && s.score.max !== null && <p>{s.score.current} of {s.score.max} {w.points}</p>}
                  <p>{pct === null && na.score ? `${na.score}.` : change !== null ? `${change >= 0 ? "+" : ""}${change} since ${first?.d}` : "The trend appears after a few days of checks."}</p>
                  {history.length > 1 && <Sparkline values={history.map((h) => h.p)} color="var(--cl-tone)" height={30} label={`${w.score} over time`} />}
                </div>
              </div>
            </section>

            <section className={`cl-panel ${threat ? "tone-bad" : off.length || risky.length ? "tone-warn" : "tone-good"}`} aria-label="Security highlights">
              <h2>Security highlights</h2>
              <div className="cl-stats">
                {net && <div className={`cl-stat ${exposed.length ? "tone-bad" : "tone-good"}`}><strong>{exposed.length}</strong><span>Open to the internet</span><small>of {net.public} public machine(s)</small></div>}
                {sign?.available && <div className={`cl-stat ${attacks.length ? "tone-bad" : "tone-good"}`}><strong>{attacks.length}</strong><span>Sign-in attacks</span><small>last {w.signinHours} hours</small></div>}
                {s.activity && <div className={`cl-stat ${risky.length ? "tone-warn" : "tone-good"}`}><strong>{risky.length}</strong><span>Changes to review</span><small>last 48 hours</small></div>}
                <div className={`cl-stat ${alerts.length ? "tone-bad" : "tone-good"}`}><strong>{alerts.length}</strong><span>Active alerts</span><small>{highAlerts} high</small></div>
                <div className={`cl-stat ${high.length ? "tone-bad" : "tone-good"}`}><strong>{high.length}</strong><span>High-severity fixes</span><small>{recs.length} open in total</small></div>
                <div className={`cl-stat ${off.length ? "tone-warn" : "tone-good"}`}><strong>{off.length}</strong><span>Protection off</span><small>of {plans.length} plan(s)</small></div>
              </div>
              {bySev.length > 0 && (
                <>
                  <div className="cl-sevbar" role="img" aria-label={`Open recommendations by severity: ${bySev.map((x) => `${x.n} ${x.k}`).join(", ")}`}>
                    {bySev.map((x) => <i key={x.k} className={`sev-${x.k}`} style={{ width: `${(100 * x.n) / recs.length}%` }} />)}
                  </div>
                  <div className="cl-sevlegend">{bySev.map((x) => <span key={x.k}><span className={`swatch sev-${x.k}`} />{x.n} {x.k}</span>)}</div>
                </>
              )}
            </section>

            <section className="cl-panel tone-cost" aria-label="Cost and savings">
              <h2>Cost this month</h2>
              <div className="cl-money">{cost ? money(cost.month_to_date, cost.currency) : "n/a"}</div>
              <div className="cl-money-sub">{cost ? "so far" : na.cost ? `Not shown: ${na.cost}.` : "Cost could not be read."}</div>
              {cost && (
                <dl className="cl-pairs">
                  {forecast !== null && <><dt>Forecast for the month</dt><dd>{money(forecast, cost.currency)}{delta !== null && <> <span className={delta > 0 ? "cl-up" : "cl-down"}>{delta > 0 ? "+" : ""}{delta}%</span></>}</dd></>}
                  {cost.last_month !== null && <><dt>Last month</dt><dd>{money(cost.last_month, cost.currency)}</dd></>}
                  {cost.by_service[0] && <><dt>Largest service</dt><dd>{cost.by_service[0].name}</dd></>}
                </dl>
              )}
              {savings.length > 0 && (
                <div className="cl-saving">
                  <strong>{totalSaving ? `Save up to ${money(totalSaving, cur)} ${w.savingPeriod}` : `${savings.length} saving recommendation(s)`}</strong>
                  <small>{savings.length} recommendation(s), listed below</small>
                </div>
              )}
            </section>
          </div>

          {(s.missing.length > 0 || s.stale.length > 0) && (
            <section className="card notice" aria-label="Parts not read">
              <strong>Not read in the last check</strong>
              {s.stale.length > 0 && <p className="muted small">Showing the previous values for: {s.stale.join(", ")}.</p>}
              <ul className="plain small">{s.missing.map((m) => <li key={m}>{m}</li>)}</ul>
            </section>
          )}

          {(net !== undefined || sign !== undefined || s.activity !== undefined) && (
            <>
              <h2 className="cl-section">Threats and exposure</h2>
              <div className="cl-grid">
                {net !== undefined && (
                  <section className={`cl-panel ${exposed.length ? "tone-bad" : "tone-good"}`} aria-label="Open to the internet">
                    <h2>Open to the internet</h2>
                    {net === null ? <p className="muted">{na.network ? `Not available: ${na.network}.` : "Could not be read."}</p> : exposed.length === 0 ? (
                      <p className="cl-clear"><span>No machine can be reached on a management or database port<small>{net.public} machine(s) with a public address and {net.nsgs} firewall rule set(s) checked.</small></span></p>
                    ) : (
                      <div className="table-wrap">
                        <table aria-label="Machines open to the internet" className="compact">
                          <thead><tr><th>Machine</th><th>Public address</th><th>Reachable from any address on</th></tr></thead>
                          <tbody>
                            {exposed.map((x) => (
                              <tr key={`${x.account}/${x.vm}/${x.ip}`}>
                                <td>{x.vm}<div className="muted small">{x.account}</div></td>
                                <td className="mono small">{x.ip}</td>
                                <td><span className="cl-ports">{x.ports.map((p) => <span key={p}>{p}</span>)}</span></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {net && net.rules.length > 0 && (
                      <details className="cl-more">
                        <summary>{net.rules.length} firewall rule(s) allow these ports from any address</summary>
                        <ul className="plain small">
                          {net.rules.map((r) => <li key={`${r.account}/${r.nsg}/${r.rule}`}>{r.nsg}, rule {r.rule}: {r.ports.join(", ")}{r.attached === 0 ? " (group not attached to anything)" : ""}</li>)}
                        </ul>
                      </details>
                    )}
                  </section>
                )}
                {sign !== undefined && (
                  <section className={`cl-panel ${!sign?.available ? "tone-off" : attacks.length ? "tone-bad" : "tone-good"}`} aria-label="Sign-in attacks">
                    <h2>Sign-in attacks, last {w.signinHours} hours</h2>
                    {sign === null ? <p className="muted">Could not be read.</p> : !sign.available ? (
                      <>
                        <p className="muted">Not switched on: {sign.why}.</p>
                        <p className="muted small">Optional. It finds password guessing and password spray against the accounts of this tenant.</p>
                      </>
                    ) : attacks.length === 0 ? (
                      <p className="cl-clear"><span>No password guessing or password spray<small>{sign.failed} failed sign-in(s) on {sign.users} account(s), none in an attack pattern.</small></span></p>
                    ) : (
                      <ul className="cl-events" aria-label="Sign-in attack list">
                        {attacks.map((a) => (
                          <li key={`${a.kind}/${a.subject}`}>
                            <span className={`sev sev-${a.severity}`}>{a.severity}</span>
                            <div>{a.title}<small>{a.detail}{a.time ? `. Last seen ${ago(a.time)}` : ""}</small></div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                )}
              </div>
              {s.activity !== undefined && (
                <section className={`cl-panel cl-wide ${risky.length ? "tone-warn" : "tone-good"}`} aria-label="Changes and activity">
                  <div className="cl-panel-head"><h2>Changes and activity, last 48 hours</h2><span className="muted small">{activity.length} security-relevant change(s)</span></div>
                  {s.activity === null ? <p className="muted">{na.activity ? `Not available: ${na.activity}.` : "Could not be read."}</p> : activity.length === 0 ? (
                    <p className="cl-clear"><span>No security-relevant change<small>Watched: access granted, firewall rules changed, logging or protection removed, commands run on machines, deletions, and callers refused many times.</small></span></p>
                  ) : (
                    <div className="table-wrap">
                      <table aria-label={`${w.title} activity`} className="compact">
                        <thead><tr><th>Severity</th><th>What happened</th><th>Who</th><th>From</th><th>On</th><th>When</th></tr></thead>
                        <tbody>
                          {activity.map((e, i) => (
                            <tr key={i}>
                              <td><span className={`sev sev-${e.severity}`}>{e.severity}</span></td>
                              <td>{e.what}</td>
                              <td className="small">{e.caller}</td>
                              <td className="mono small">{e.ip ?? ""}</td>
                              <td className="mono small">{e.resource ?? ""}<div className="muted">{e.account}</div></td>
                              <td className="small" title={fmtDateTime(e.time)}>{ago(e.time)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}
            </>
          )}

          <h2 className="cl-section">Security</h2>
          <div className="cl-grid">
            <section className={`cl-panel ${alerts.length ? "tone-bad" : "tone-good"}`} aria-label={w.alerts}>
              <h2>{w.alerts}</h2>
              {alerts.length === 0 ? (na.alerts ? <p className="muted">Not available: {na.alerts}.</p> : s.alerts === null ? <p className="muted">Could not be read.</p> : <p className="cl-clear"><span>No active alerts<small>{w.alertsEmpty}</small></span></p>) : (
                <div className="table-wrap">
                  <table aria-label={`${w.title} alerts`} className="compact">
                    <thead><tr><th>Severity</th><th>Alert</th><th>Resource</th><th>When</th></tr></thead>
                    <tbody>
                      {alerts.map((a) => (
                        <tr key={a.id}>
                          <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                          <td>{a.url ? <a href={a.url} target="_blank" rel="noreferrer">{a.title}</a> : a.title}
                            {a.description && <div className="muted small">{a.description}</div>}</td>
                          <td className="mono small">{a.resource ?? ""}{a.account && <div className="muted">{a.account}</div>}</td>
                          <td className="small" title={fmtDateTime(a.time)}>{ago(a.time)}{a.status !== "active" ? `, ${a.status}` : ""}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {gains.length > 0 && (
              <section className="cl-panel tone-good" aria-label="Biggest score gains">
                <h2>Fix these first: biggest score gains</h2>
                <ul className="cl-gains">
                  {gains.slice(0, 6).map((c) => (
                    <li key={c.name}>
                      <span>{c.name}</span><span className="cl-gain">+{c.gain} pts</span>
                      <span className="cl-track" aria-hidden="true"><span className="cl-fill" style={{ width: `${(100 * c.current) / c.max}%` }} /></span>
                      <small>{c.current} of {c.max} points now, {c.unhealthy} resource(s) to fix</small>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>

          <section className={`cl-panel cl-wide ${off.length ? "tone-warn" : "tone-good"}`} aria-label={w.plans}>
            <div className="cl-panel-head"><h2>{w.plans}</h2><span className="muted small">{plans.length - off.length} of {plans.length} on</span></div>
            {plans.length === 0 ? <p className="muted">{s.plans === null ? "Could not be read." : "None reported."}</p> : planAccounts.map((acc) => (
              <div key={acc} style={{ marginBottom: "0.5rem" }}>
                {planAccounts.length > 1 && <div className="small muted" style={{ marginBottom: "0.25rem" }}>{acc}</div>}
                <div className="cl-plans">{plans.filter((p) => p.account === acc).map((p) => <span key={p.name} className={`cl-plan ${p.on ? "on" : "off"}`} title={p.tier}>{p.name}: {p.on ? "on" : "off"}</span>)}</div>
              </div>
            ))}
          </section>

          {pol !== undefined && (
            <section className={`cl-panel cl-wide ${pol && pol.resources ? "tone-warn" : "tone-good"}`} aria-label="Policy and compliance">
              <div className="cl-panel-head"><h2>Policy and compliance</h2>{pol && (pol.resources > 0 || pol.policies > 0) && <span className="muted small">{pol.resources} resource(s) do not comply, with {pol.policies} {pol.assignments ? "policy rule(s)" : "check(s)"}</span>}</div>
              {pol === null ? <p className="muted">Could not be read.</p> : (
                <div className="cl-cols">
                  {pol.assignments && (
                    <div>
                      <h3>Azure Policy assignments</h3>
                      {pol.assignments.length === 0 ? <p className="cl-clear"><span>Every resource complies with the assigned policies</span></p> : (
                        <ul className="cl-bars" aria-label="Policy assignments">
                          {pol.assignments.map((a) => (
                            <li key={`${a.account}/${a.name}`}>
                              <span>{a.name}</span><span className="cl-count">{a.resources} resource(s)</span>
                              <span className="cl-track" aria-hidden="true"><span className="cl-fill" style={{ width: `${(100 * a.resources) / maxPolicy}%` }} /></span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                  <div>
                    <h3>Regulatory standards</h3>
                    {pol.standards.length === 0 ? <p className="muted small">{na.standards ? `Not available: ${na.standards}.` : "No standard is being assessed."}</p> : (
                      <ul className="cl-gains" aria-label="Regulatory standards">
                        {pol.standards.map((x) => (
                          <li key={`${x.account}/${x.name}`}>
                            <span>{x.name}</span>
                            {x.passed === null ? <span className="cl-gain cl-failing">{x.failed} control(s) failing</span> : <span className="cl-gain">{x.passed} of {x.passed + x.failed} pass</span>}
                            {x.passed !== null && <span className="cl-track" aria-hidden="true"><span className="cl-fill" style={{ width: `${(100 * x.passed) / Math.max(1, x.passed + x.failed)}%` }} /></span>}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}
            </section>
          )}

          <section className="cl-panel cl-wide" aria-label={w.recs}>
            <div className="cl-panel-head">
              <h2>{w.recs}</h2>
              <div className="cl-filter" role="group" aria-label="Filter by severity">
                <button type="button" aria-pressed={sev === "all"} onClick={() => setSev("all")}>All {recs.length}</button>
                {bySev.map((x) => <button key={x.k} type="button" aria-pressed={sev === x.k} onClick={() => setSev(x.k)}>{x.k} {x.n}</button>)}
              </div>
            </div>
            {recs.length === 0 ? <p className="muted">{na.recommendations ? `Not available: ${na.recommendations}.` : s.recommendations === null ? "Could not be read." : "Nothing open."}</p> : (
              <div className="table-wrap">
                <table aria-label={`${w.title} recommendations`} className="compact">
                  <thead><tr><th>Severity</th><th>What to fix</th><th>Resources</th><th>Where</th></tr></thead>
                  <tbody>
                    {shown.map((r) => (
                      <tr key={r.name}>
                        <td><span className={`sev sev-${r.severity}`}>{r.severity}</span></td>
                        <td>{r.name}</td>
                        <td><span className={`cl-res tone-sev-${r.severity}`}>{r.resources}<i style={{ width: `${Math.max(4, Math.round((60 * r.resources) / maxRes))}px` }} /></span></td>
                        <td className="small">{r.accounts.slice(0, 3).join(", ")}{r.accounts.length > 3 ? ` and ${r.accounts.length - 3} more` : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <h2 className="cl-section">Cost and savings</h2>
          <div className="cl-grid">
            {days.length > 1 && (
              <section className="cl-panel tone-cost" aria-label="Cost per day">
                <h2>Cost per day</h2>
                <CostDays days={days} month={month} currency={cur} />
              </section>
            )}
            <section className="cl-panel tone-cost" aria-label="Cost by service">
              <h2>Cost by service, this month</h2>
              {!cost ? <p className="muted">{na.cost ? `Not shown: ${na.cost}.` : "Could not be read."}</p> : cost.by_service.length === 0 ? <p className="muted">No cost recorded this month.</p> : (
                <ul className="cl-services" aria-label="Cost by service list">
                  {cost.by_service.map((x) => (
                    <li key={x.name}>
                      <span>{x.name}</span><span className="cl-share">{Math.round((100 * x.amount) / totalService)}%</span><span className="cl-amount">{money(x.amount, cost.currency)}</span>
                      <span className="cl-track" aria-hidden="true"><span className="cl-fill" style={{ width: `${(100 * x.amount) / topService}%` }} /></span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <section className="cl-panel cl-wide tone-good" aria-label={w.savings}>
            <div className="cl-panel-head"><h2>{w.savings}</h2>{totalSaving > 0 && <span className="small">up to <strong>{money(totalSaving, cur)}</strong> {w.savingPeriod}</span>}</div>
            {savings.length === 0 ? <p className="muted">{na.savings ? `Not available: ${na.savings}.` : s.savings === null ? "Could not be read." : "No saving recommendations."}</p> : (
              <>
                <ul className="cl-savings" aria-label="Savings">
                  {groups.map((g) => (
                    <li key={g.title}>
                      <details>
                        <summary><span>{g.title} <small>({g.items.length})</small></span><strong>{g.total ? money(g.total, cur) : ""}</strong></summary>
                        <ul>
                          {g.items.map((x, i) => (
                            <li key={i}><span>{x.detail || x.resource || x.account || "Recommendation"}{x.impact ? `, ${x.impact} impact` : ""}</span><span>{x.saving ? money(x.saving, x.currency ?? cur) : ""}</span></li>
                          ))}
                        </ul>
                      </details>
                    </li>
                  ))}
                </ul>
                <p className="muted small">Some recommendations are alternatives for the same resource (for example a one-year or a three-year reservation), so the total is an upper limit.</p>
              </>
            )}
          </section>
        </>
      )}
    </>
  );
}

export function CloudAzure() {
  return <CloudPage w={AZURE} />;
}

export function CloudAws() {
  return <CloudPage w={AWS} />;
}

export function CloudGoogle() {
  return <CloudPage w={GOOGLE} />;
}

export function CloudOracle() {
  return <CloudPage w={ORACLE} />;
}
