import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Dark Web Monitoring: own email accounts found in public breach data and leaks traded on the dark web
// (XposedOrNot free, Have I Been Pwned paid). Only the organisation's own addresses are ever sent.

interface Breach { name: string; date: string; data: string; password_risk: string }
interface Exposure {
  checked: number; exposed: number; last_check: string | null; sources: string[];
  accounts: { account: string; severity: "high" | "medium" | "low"; breaches: Breach[]; first_seen: string | null; checked_at: string; latest: string; sources: string[] }[];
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
                <thead><tr><th>Account</th><th>Severity</th><th>Breaches</th><th>Latest</th><th>Found</th></tr></thead>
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
                          <ul className="small">
                            {a.breaches.map((b) => (
                              <li key={b.name}><strong>{b.name}</strong> {b.date && `(${b.date})`}: {b.data || "data types not given"}{b.password_risk && ` · password ${RISK[b.password_risk] ?? b.password_risk}`}</li>
                            ))}
                          </ul>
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
      <p className="muted small">Your own email accounts in public data breaches and leaks traded on the dark web: which breach, when, which data and how exposed the password was. Accounts with a password exposed are findings on Alerts (DW-01, DW-02).</p>
      {error && <p role="alert" className="error">{error}</p>}
      {e && <ExposureSection e={e} />}
    </>
  );
}
