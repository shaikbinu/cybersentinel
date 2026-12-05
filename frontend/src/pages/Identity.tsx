import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Identity Security: Microsoft 365 / Entra ID posture and sign-in activity from the read-only Graph connector.

interface Check { key: string; status: "pass" | "warn" | "fail"; text: string }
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
  failed_signins: { total: number; addresses: number; accounts: number; top_countries: Top[]; top_accounts: Top[] };
  recent: { id: number; ts: string; severity: string; level: number; rule: string; user: string | null; src_ip: string | null; country: string | null; url: string | null }[];
}

const CHIP = { pass: "good", warn: "warn", fail: "bad" } as const;
const WORD = { pass: "OK", warn: "Review", fail: "Fix" } as const;
const tops = (rows: Top[]) => rows.map((t) => `${t.value} (${t.count})`).join(", ");

export function Identity() {
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Summary>("/identity/summary").then(setD).catch((e: Error) => setError(e.message)); }, []);

  return (
    <>
      <h1>Identity Security</h1>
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

          <h2>Posture {d.posture_at && <small className="muted">checked {ago(d.posture_at)}</small>}</h2>
          {d.checks.length === 0 ? <p className="muted">No posture snapshot yet (taken every six hours).</p> : (
            <ul className="check-list" aria-label="Posture checks">
              {d.checks.map((c) => (
                <li key={c.key}><span className={`pill ${CHIP[c.status]}`}>{WORD[c.status]}</span> {c.text}</li>
              ))}
            </ul>
          )}
          {d.missing.length > 0 && <p className="muted small">Not checked (permission missing): {d.missing.map((m) => m.split(":")[0]).join(", ")}</p>}
          {d.posture.mfa && d.posture.mfa.admins_without_mfa.length > 0 && (
            <>
              <h3>Administrators without MFA</h3>
              <ul className="mono small">{d.posture.mfa.admins_without_mfa.map((u) => <li key={u}>{u}</li>)}</ul>
            </>
          )}

          <h2>Failed sign-ins ({d.days} days)</h2>
          <dl className="facts">
            <dt>Failed sign-ins</dt><dd>{d.failed_signins.total} from {d.failed_signins.addresses} address(es) for {d.failed_signins.accounts} account(s)</dd>
            {d.failed_signins.top_countries.length > 0 && (<><dt>Countries</dt><dd>{tops(d.failed_signins.top_countries)}</dd></>)}
            {d.failed_signins.top_accounts.length > 0 && (<><dt>Accounts tried most</dt><dd className="mono">{tops(d.failed_signins.top_accounts)}</dd></>)}
          </dl>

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
