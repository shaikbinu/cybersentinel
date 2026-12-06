import { useEffect, useState } from "react";
import { api } from "../api";
import { Bars, type DayPoint, SigninTrend } from "../components/Bars";
import { ago, fmtDate, fmtDateTime, fmtTime } from "../time";

// M365 Security: Microsoft 365 / Entra ID posture and sign-in activity from the read-only Graph connector.

interface Check { key: string; status: "pass" | "warn" | "fail"; text: string; steps: string | null }
interface FailedRow {
  id: number; ts: string; account: string | null; src_ip: string | null; country: string | null; city: string | null;
  reason: string | null; error_code: number | null; client: string | null; app: string | null; mfa: string | null;
  success_after: boolean; success_after_same_address: boolean; organisation_address: string | null;
}
interface Top { value: string; count: number }
interface Summary {
  configured: boolean; enabled: boolean; last_success: string | null; last_error: string | null; skipped: string[];
  posture_at: string | null; missing: string[]; checks: Check[];
  posture: {
    mfa: { users: number; without_mfa: number; admins: number; admins_without_mfa: string[] } | null;
    roles: { global_admins: number; privileged_roles: Record<string, number> } | null;
    conditional_access: { total: number; enabled: number; report_only: number } | null;
    security_defaults: boolean | null;
  };
  days: number;
  rules: { rule_id: string; description: string; level: number; count: number; addresses: number; last: string }[];
  analytics?: {
    accounts_signed_in: number; addresses_signed_in: number; failed: number; failed_accounts: number; legacy_failed: number;
    top_ips: { ip: string; country: string | null; failed: number; accounts_failed: number; accounts_signed_in: number; organisation: string | null }[];
    top_users: { account: string; failed: number; failed_from: number; signed_in_from: number; last: string | null }[];
  };
  organisation_addresses: { address: string; accounts: number | null; source: string }[];
  failed_signins: { total: number; addresses: number; accounts: number; top_countries: Top[]; top_accounts: Top[] };
  dashboard?: {
    tiles: { attacked_accounts: number; accounts_5_failures: number; mfa_coverage: number | null; users: number | null; without_mfa: number | null;
      risky_signins: number; risk_detections: number; flagged_successes: number; failed: number; accounts_signed_in: number; admin_changes: number };
    trend: DayPoint[];
    gaps: { key: string; status: "fail" | "warn"; severity: string; text: string; steps: string | null }[];
  };
  activity?: { state?: "ok" | "waiting" | "no_permission" | "error" | "retrying"; message?: string; at?: string; enabled?: string[]; events?: Record<string, number>;
    problems?: Record<string, string>; retry_at?: string; since?: string; fails?: number };
  infostealer?: { account: string; severity: string; infections: number; latest: string | null; machines: string[]; m365_active: boolean; failed_signins_30d: number }[];
  mail_share?: { id: number; ts: string; severity: string; rule_id: string; rule: string; user: string | null; src_ip: string | null; kind: string }[];
  recent: { id: number; ts: string; severity: string; level: number; rule: string; user: string | null; src_ip: string | null; country: string | null; url: string | null }[];
}

const CHIP = { pass: "good", warn: "warn", fail: "bad" } as const;
const WORD = { pass: "OK", warn: "Review", fail: "Fix" } as const;
const tops = (rows: Top[]) => rows.map((t) => `${t.value} (${t.count})`).join(", ");

export function Identity() {
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [failed, setFailed] = useState<FailedRow[] | null>(null);
  const [filter, setFilter] = useState("");
  useEffect(() => { api<Summary>("/identity/summary").then(setD).catch((e: Error) => setError(e.message)); }, []);
  useEffect(() => {
    if (d?.configured) api<{ rows: FailedRow[] }>(`/identity/failed-signins?days=${d.days}`).then((r) => setFailed(r.rows)).catch((e: Error) => setError(e.message));
  }, [d]);
  const q = filter.trim().toLowerCase();
  const shown = (failed ?? []).filter((r) => !q || [r.account, r.src_ip, r.country, r.reason].some((v) => (v ?? "").toLowerCase().includes(q)));

  return (
    <>
      <h1>M365 Security</h1>
      <p className="muted small">Microsoft 365 / Entra ID, read-only through Microsoft Graph: identity posture every six hours, security alerts and sign-in activity every two minutes.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && !d.configured && (
        <p className="muted">Not connected yet. An administrator sets it up under Integrations, Microsoft 365 / Entra ID.</p>
      )}
      {d && d.configured && (
        <>
          <div className="tiles" aria-label="Connector">
            <div className={`tile ${d.last_error ? "status-down" : d.last_success ? "status-ok" : "status-degraded"}`}>
              <span className="dot" aria-hidden="true" />
              <div>
                <strong>Microsoft 365 / Entra ID</strong>
                <small>{d.last_error ? `Error: ${d.last_error}` : d.last_success ? `Connected, last data ${ago(d.last_success)}` : "Waiting for the first pass"}</small>
                {d.skipped.length > 0 && <small>Not readable (permission or licence): {d.skipped.map((s) => s.split(":")[0]).join(", ")}</small>}
              </div>
            </div>
          </div>

          {d.dashboard && (
            <section aria-label="M365 overview">
              <div className="kpis" aria-label="M365 summary">
                <div className={`kpi${d.dashboard.tiles.attacked_accounts ? "" : " kpi-off"}`}><span className="kpi-label">Accounts under attack</span><span className="kpi-value">{d.dashboard.tiles.attacked_accounts}</span><span className="kpi-sub">open incidents; {d.dashboard.tiles.accounts_5_failures} accounts with 5+ failures</span></div>
                <div className="kpi"><span className="kpi-label">MFA coverage</span><span className="kpi-value">{d.dashboard.tiles.mfa_coverage === null ? "n/a" : `${d.dashboard.tiles.mfa_coverage}%`}</span><span className="kpi-sub">{d.dashboard.tiles.without_mfa ?? "?"} of {d.dashboard.tiles.users ?? "?"} users without MFA</span></div>
                <div className={`kpi${d.dashboard.tiles.risky_signins ? "" : " kpi-off"}`}><span className="kpi-label">Risky sign-ins</span><span className="kpi-value">{d.dashboard.tiles.risky_signins}</span><span className="kpi-sub">{d.dashboard.tiles.flagged_successes} flagged successes, {d.dashboard.tiles.risk_detections} Entra risk detections</span></div>
                <div className="kpi"><span className="kpi-label">Failed sign-ins</span><span className="kpi-value">{d.dashboard.tiles.failed}</span><span className="kpi-sub">{d.dashboard.tiles.accounts_signed_in} accounts signed in successfully</span></div>
                <div className={`kpi${d.dashboard.tiles.admin_changes ? "" : " kpi-off"}`}><span className="kpi-label">Admin changes</span><span className="kpi-value">{d.dashboard.tiles.admin_changes}</span><span className="kpi-sub">roles, apps, Conditional Access, MFA</span></div>
              </div>
              <div className="two-col">
                <div>
                  <h3>Sign-ins per day ({d.days} days)</h3>
                  <SigninTrend points={d.dashboard.trend} />
                </div>
                <div>
                  <h3>Posture gaps</h3>
                  {d.dashboard.gaps.length === 0 ? <p className="muted">None: every check passes.</p> : (
                    <ul className="gap-list" aria-label="Posture gaps">
                      {d.dashboard.gaps.map((g) => <li key={g.key}><span className={`sev sev-${g.severity}`}>{g.severity}</span> <span>{g.text}</span></li>)}
                    </ul>
                  )}
                </div>
              </div>
              <div className="two-col">
                <Bars label="Top attacking countries (failed sign-ins)" rows={d.failed_signins.top_countries} />
                <Bars label="Most targeted accounts" rows={d.failed_signins.top_accounts} onPick={setFilter} />
              </div>
            </section>
          )}

          {(d.infostealer?.length ?? 0) > 0 && (
            <section aria-label="Accounts on infected computers">
              <h2>Accounts on computers infected by password-stealing malware ({d.infostealer!.length})</h2>
              <p className="muted small">From Dark Web Monitoring: these addresses were found in infostealer logs. Reset the password, revoke sessions and check the computer. <a href="/darkweb">Full detail</a></p>
              <div className="table-wrap">
                <table className="compact" aria-label="Infostealer accounts">
                  <thead><tr><th>Account</th><th>Severity</th><th>Newest infection</th><th>Computers</th><th>Active in M365</th><th>Failed sign-ins 30 d</th></tr></thead>
                  <tbody>{d.infostealer!.map((a) => (
                    <tr key={a.account}><td className="mono small">{a.account}</td><td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                      <td>{a.latest ? `${fmtDate(a.latest)} (${ago(a.latest)})` : "unknown"}</td><td className="small">{a.machines.join(", ")}</td>
                      <td>{a.m365_active ? "yes" : "no"}</td><td>{a.failed_signins_30d || ""}</td></tr>))}</tbody>
                </table>
              </div>
            </section>
          )}

          <h2>Mailbox and SharePoint / OneDrive</h2>
          {(!d.activity || d.activity.state !== "ok") ? (
            <p className="muted">{!d.activity?.state ? "Not started yet (checked every 5 minutes)." : d.activity.state === "waiting" ? "Waiting: approve manage.office.com under Integrations, Internet access." : d.activity.state === "no_permission" ? `Needs the permission Office 365 Management APIs > ActivityFeed.Read (Application) with admin consent in Entra. ${d.activity.message ?? ""}` : d.activity.state === "retrying" ? `Microsoft's service is not answering yet: ${d.activity.message ?? ""}. Trying again automatically${d.activity.retry_at ? ` at ${fmtTime(d.activity.retry_at)}` : ""} (attempt ${d.activity.fails ?? 1}${d.activity.since ? `, since ${ago(d.activity.since)}` : ""}). For a tenant that has just been connected this can take a few hours.` : `Error: ${d.activity.message ?? ""}`}</p>
          ) : (
            <p className="muted small">Reading {(d.activity.enabled ?? []).join(", ")}{d.activity.at ? `, last read ${ago(d.activity.at)}` : ""}: forwarding and hiding inbox rules, mailbox forwarding, transport rules, mailbox permissions, "anyone" links, guest sharing, malware in files, mass download or delete.</p>
          )}
          {d.activity?.state === "ok" && Object.entries(d.activity.problems ?? {}).map(([k, v]) => <p key={k} className="muted small">{k}: {v}</p>)}
          {(d.mail_share?.length ?? 0) > 0 && (
            <div className="table-wrap">
              <table className="compact" aria-label="Mailbox and SharePoint alerts">
                <thead><tr><th>Time</th><th>Severity</th><th>Where</th><th>What</th><th>Account</th><th>From</th></tr></thead>
                <tbody>
                  {d.mail_share?.map((a) => (
                    <tr key={a.id}>
                      <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                      <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                      <td>{a.kind}</td><td>{a.rule}</td><td className="mono small">{a.user ?? ""}</td><td className="mono small">{a.src_ip ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Posture {d.posture_at && <small className="muted">checked {ago(d.posture_at)}</small>}</h2>
          {d.checks.length === 0 ? <p className="muted">No posture snapshot yet (taken every six hours).</p> : (
            <ul className="check-list" aria-label="Posture checks">
              {d.checks.map((c) => (
                <li key={c.key}>
                  <span className={`pill ${CHIP[c.status]}`}>{WORD[c.status]}</span> {c.text}
                  {c.steps && <div className="muted small">How: {c.steps}</div>}
                </li>
              ))}
            </ul>
          )}
          {d.missing.length > 0 && <p className="muted small">Not checked (permission missing): {d.missing.map((m) => m.split(":")[0]).join(", ")}</p>}
          {d.posture.mfa && d.posture.mfa.admins_without_mfa.length > 0 && (
            <>
              <h3>Administrators without MFA</h3>
              <ul className="mono small">{d.posture.mfa.admins_without_mfa.map((u) => (
                <li key={u}>{u}{/^sync_.*\.onmicrosoft\.com$/i.test(u) && <span className="muted"> (directory sync account, Entra Connect: no MFA by design)</span>}</li>
              ))}</ul>
            </>
          )}

          {d.analytics && (
            <section aria-label="Sign-in analytics">
              <h2>Sign-ins ({d.days} days)</h2>
              <div className="tiles">
                <div className="tile"><div><small>Signed in</small><strong>{d.analytics.accounts_signed_in}</strong><small>accounts from {d.analytics.addresses_signed_in} addresses</small></div></div>
                <div className="tile status-degraded"><div><small>Failed</small><strong>{d.analytics.failed}</strong><small>for {d.analytics.failed_accounts} accounts</small></div></div>
                <div className="tile"><div><small>Legacy authentication</small><strong>{d.analytics.legacy_failed}</strong><small>failed attempts (IMAP, POP, SMTP, ActiveSync)</small></div></div>
              </div>
              <div className="two-col">
                <div className="table-wrap">
                  <h3>Top addresses <small className="muted">click to filter</small></h3>
                  <table className="compact" aria-label="Top addresses">
                    <thead><tr><th>Address</th><th>Country</th><th>Failed</th><th>Accounts failed</th><th>Accounts signed in</th></tr></thead>
                    <tbody>
                      {d.analytics.top_ips.map((r) => (
                        <tr key={r.ip} className="clickable" onClick={() => setFilter(r.ip)}>
                          <td className="mono small">{r.ip}{r.organisation && <span className="muted" title={r.organisation}> (organisation)</span>}</td>
                          <td>{r.country ?? ""}</td><td>{r.failed}</td><td>{r.accounts_failed}</td><td>{r.accounts_signed_in}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="table-wrap">
                  <h3>Top users <small className="muted">click to filter</small></h3>
                  <table className="compact" aria-label="Top users">
                    <thead><tr><th>Account</th><th>Failed</th><th>Failed from</th><th>Signed in from</th><th>Last</th></tr></thead>
                    <tbody>
                      {d.analytics.top_users.map((r) => (
                        <tr key={r.account} className="clickable" onClick={() => setFilter(r.account)}>
                          <td className="mono small">{r.account}</td><td>{r.failed}</td><td>{r.failed_from} address(es)</td>
                          <td>{r.signed_in_from} address(es)</td><td>{r.last ? ago(r.last) : ""}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}

          <h2>Failed sign-ins ({d.days} days)</h2>
          <dl className="facts">
            <dt>Failed sign-ins</dt><dd>{d.failed_signins.total} from {d.failed_signins.addresses} address(es) for {d.failed_signins.accounts} account(s)</dd>
            {d.failed_signins.top_countries.length > 0 && (<><dt>Countries</dt><dd>{tops(d.failed_signins.top_countries)}</dd></>)}
            {d.failed_signins.top_accounts.length > 0 && (<><dt>Accounts tried most</dt><dd className="mono">{tops(d.failed_signins.top_accounts)}</dd></>)}
          </dl>

          <h3>Failed sign-ins by account and address</h3>
          <div className="row">
            <label className="grow">Filter<input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Account, address, country or reason" /></label>
            <a className="btn-link ghost" href={`/api/v1/identity/failed-signins?days=${d.days}&format=csv`} download>Export CSV</a>
          </div>
          {failed === null ? <p className="muted">Loading…</p> : shown.length === 0 ? <p className="muted">No failed sign-ins{q ? " match" : " in the window"}.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Failed sign-ins">
                <thead><tr><th>Time</th><th>Account</th><th>Source address</th><th>Country</th><th>Error reason</th><th>Client app</th><th>MFA</th><th>Success afterwards</th></tr></thead>
                <tbody>
                  {shown.slice(0, 500).map((r) => (
                    <tr key={r.id}>
                      <td title={fmtDateTime(r.ts)}>{fmtDateTime(r.ts)}</td>
                      <td className="mono small">{r.account ?? ""}</td>
                      <td className="mono small">{r.src_ip ?? ""}{r.organisation_address && <span className="muted" title={r.organisation_address}> (organisation)</span>}</td>
                      <td>{[r.country, r.city].filter(Boolean).join(", ")}</td>
                      <td>{r.reason ?? ""}</td><td>{r.client ?? ""}</td><td className="small">{r.mfa ?? ""}</td>
                      <td>{r.success_after ? (r.success_after_same_address ? "Yes, same address" : "Yes, other address") : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {shown.length > 500 && <p className="muted small">Showing 500 of {shown.length}; the CSV export has all of them.</p>}
            </div>
          )}

          <h3>Organisation addresses</h3>
          <p className="muted small">A successful sign-in from these is normal (shared office address). Learned when 5 or more accounts sign in from an address within 30 days; add your own under Integrations, Microsoft 365 / Entra ID.</p>
          {d.organisation_addresses.length === 0 ? <p className="muted">None yet.</p> : (
            <ul className="mono small">{d.organisation_addresses.map((o) => <li key={o.address}>{o.address} <span className="muted">({o.source === "learned" ? `${o.accounts} accounts` : "allow-list"})</span></li>)}</ul>
          )}

          <h2>Detections</h2>
          {d.rules.length === 0 ? <p className="muted">Nothing in the window.</p> : (
            <div className="table-wrap">
              <table aria-label="Identity detections">
                <thead><tr><th>Detection</th><th>Level</th><th>Events</th><th>Addresses</th><th>Last seen</th></tr></thead>
                <tbody>
                  {d.rules.map((r) => (
                    <tr key={r.rule_id}>
                      <td>{r.description} <small className="muted">#{r.rule_id}</small></td>
                      <td>{r.level}</td><td>{r.count}</td><td>{r.addresses}</td>
                      <td title={fmtDateTime(r.last)}>{ago(r.last)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h2>Latest notable events</h2>
          {d.recent.length === 0 ? <p className="muted">Nothing at level 7 or above.</p> : (
            <div className="table-wrap">
              <table className="compact" aria-label="Latest identity events">
                <thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Account</th><th>Address</th></tr></thead>
                <tbody>
                  {d.recent.map((a) => (
                    <tr key={a.id}>
                      <td title={fmtDateTime(a.ts)}>{ago(a.ts)}</td>
                      <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                      <td>{a.url ? <a href={a.url} target="_blank" rel="noreferrer noopener">{a.rule}</a> : a.rule}</td>
                      <td className="mono small">{a.user ?? ""}</td>
                      <td className="mono small">{a.src_ip ?? ""}{a.country ? ` ${a.country}` : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </>
  );
}
