import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";
import { Infostealer } from "./Infostealer";

// Dark Web Monitoring: own email accounts found in public breach data and leaks traded on the dark web
// (XposedOrNot free, Have I Been Pwned paid). Only the organisation's own addresses are ever sent.

interface Breach { name: string; date: string; data: string; password_risk: string }
interface Exposure {
  checked: number; exposed: number; last_check: string | null; sources: string[];
  accounts: { account: string; severity: "high" | "medium" | "low"; breaches: Breach[]; first_seen: string | null; checked_at: string; latest: string; sources: string[] }[];
  coverage?: { name: string; label: string; enabled: boolean; mode: string; domains: string[]; known_accounts: number; checked: number; waiting: number;
    per_day: number | null; checked_24h: number; days_to_finish: number; exposed: number; next_recheck: string | null }[];
  checked_accounts?: { account: string; source: string; exposed: boolean; breaches: number; severity: string | null; checked_at: string; next_check: string }[];
}

function Coverage({ e }: { e: Exposure }) {
  const [q, setQ] = useState("");
  const rows = (e.checked_accounts ?? []).filter((r) => !q || r.account.includes(q.trim().toLowerCase()));
  return (
    <>
      {(e.coverage ?? []).map((c) => (
        <div key={c.name} className="kpis" aria-label={`Coverage ${c.label}`}>
          <div className="kpi"><span className="kpi-label">Accounts known</span><span className="kpi-value">{c.known_accounts}</span><span className="kpi-sub">{c.domains.join(", ")}: admins, no-MFA accounts, then everyone who signs in to Microsoft 365</span></div>
          <div className="kpi"><span className="kpi-label">Checked</span><span className="kpi-value">{c.checked}</span><span className="kpi-sub">{c.mode === "domain" ? "whole domain (domain key)" : `${c.checked_24h} in the last 24 h, limit ${c.per_day} a day`}</span></div>
          <div className={`kpi${c.waiting ? "" : " kpi-off"}`}><span className="kpi-label">Not checked yet</span><span className="kpi-value">{c.waiting}</span><span className="kpi-sub">{c.waiting ? `about ${c.days_to_finish} day(s) at the daily limit` : "all checked"}</span></div>
          <div className={`kpi${c.exposed ? "" : " kpi-off"}`}><span className="kpi-label">Exposed</span><span className="kpi-value">{c.exposed}</span><span className="kpi-sub">{c.next_recheck ? `next re-check ${fmtDateTime(c.next_recheck)}` : "every account re-checked every 30 days"}</span></div>
        </div>
      ))}
      <h2>All checked accounts ({e.checked_accounts?.length ?? 0})</h2>
      <div className="filters"><label>Filter <input value={q} onChange={(x) => setQ(x.target.value)} placeholder="account" /></label></div>
      <div className="table-wrap">
        <table className="compact" aria-label="Checked accounts">
          <thead><tr><th>Account</th><th>Result</th><th>Breaches</th><th>Checked</th><th>Next check</th></tr></thead>
          <tbody>
            {rows.slice(0, 1000).map((r) => (
              <tr key={`${r.source}:${r.account}`}>
                <td className="mono small">{r.account}</td>
                <td>{r.exposed ? <span className={`sev sev-${r.severity}`}>exposed ({r.severity})</span> : <span className="pill good">not found</span>}</td>
                <td>{r.breaches || ""}</td>
                <td title={fmtDateTime(r.checked_at)}>{ago(r.checked_at)}</td>
                <td>{fmtDateTime(r.next_check)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
const RISK: Record<string, string> = { plaintext: "in clear text", easytocrack: "easy to crack", hardtocrack: "strongly hashed", unknown: "unknown" };

function ExposureSection({ e }: { e: Exposure | undefined }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <>
      {e?.last_check && <p className="muted small">Last check {ago(e.last_check)}</p>}
      {!e || e.sources.length === 0 ? (
        <p className="muted">Not set up. An administrator adds XposedOrNot (free) or Have I Been Pwned (paid) under Integrations, Add integration. Only your own email addresses are sent.</p>
      ) : (
        <>
          <p className="muted small">{e.checked} accounts checked by {e.sources.join(", ")}; {e.exposed} found in public breach data. Accounts with a password exposed also appear under Alerts, Findings.</p>
          {e.accounts.length === 0 ? <p className="muted">No exposed accounts found.</p> : (
            <div className="table-wrap">
              <table aria-label="Exposed accounts">
                <thead><tr><th>Account</th><th>Severity</th><th>Breaches (click for detail)</th><th>Latest breach</th><th>Found</th></tr></thead>
                <tbody>
                  {e.accounts.map((a) => (
                    <Fragment key={a.account}>
                      <tr className="clickable" onClick={() => setOpen(open === a.account ? null : a.account)}>
                        <td className="mono small">{a.account}</td>
                        <td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                        <td>{a.breaches.length}: {a.breaches.slice(0, 3).map((b) => b.name).join(", ")}{a.breaches.length > 3 ? " …" : ""}</td>
                        <td>{a.latest}</td>
                        <td title={a.first_seen ? fmtDateTime(a.first_seen) : ""}>{a.first_seen ? ago(a.first_seen) : ""}</td>
                      </tr>
                      {open === a.account && (
                        <tr><td colSpan={5}>
                          <table className="compact" aria-label={`Breaches of ${a.account}`}>
                            <thead><tr><th>Breach</th><th>When</th><th>Data exposed</th><th>Password</th></tr></thead>
                            <tbody>
                              {a.breaches.map((b) => (
                                <tr key={b.name}>
                                  <td><strong>{b.name}</strong></td><td>{b.date || "unknown"}</td>
                                  <td className="small">{(b.data || "not given").split(";").filter(Boolean).join(", ")}</td>
                                  <td>{b.password_risk ? `exposed, ${RISK[b.password_risk] ?? b.password_risk}` : /password/i.test(b.data) ? "exposed" : "not in this breach"}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                          <p className="muted small">What to do: if the password was exposed, make sure it has been changed since the breach date and that the account uses MFA; the user should change it anywhere else it was reused.</p>
                        </td></tr>
                      )}
                    </Fragment>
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

export function DarkWeb() {
  const [e, setE] = useState<Exposure | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Exposure>("/identity/exposure").then(setE).catch((x: Error) => setError(x.message)); }, []);
  return (
    <>
      <h1>Dark Web Monitoring</h1>
      <p className="muted small">Your own email accounts in public data breaches and leaks traded on the dark web: which breach, when, which data and how exposed the password was (findings DW-01, DW-02); logins stolen by infostealer malware and access offered for sale (DW-03, DW-04, DW-06).</p>
      {error && <p role="alert" className="error">{error}</p>}
      {e && <ExposureSection e={e} />}
      <Infostealer />
      <h2>Breach check coverage</h2>
      {e && e.sources.length > 0 && <Coverage e={e} />}
    </>
  );
}
