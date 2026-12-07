import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime, fmtDay } from "../time";

// Stolen logins (infostealer malware), access for sale, leaks and mentions: from an imported report and the free
// infostealer domain summary. Passwords in a report are never stored.

interface Rec { id: number; kind: string; account: string; site: string; site_host: string; category: string; severity: string; infected_at: string | null;
  machine: string | null; ip: string | null; venue: string | null; status: string | null; password_included: boolean;
  details?: { os?: string; malware_path?: string; antivirus?: string[]; corporate_logins?: number; personal_logins?: number } }
interface Acct { account: string; subject: string; severity: string; sites: string[]; categories: string[]; latest: string | null; machines: string[]; count: number }
interface DomainSummary { domain: string; employees: number; users: number; third_parties: number; last_employee: string | null; last_user: string | null;
  employee_urls: { url: string; count: number }[]; user_urls: { url: string; count: number }[]; families: { name: string; count: number }[];
  employee_passwords: Strength; user_passwords?: Strength; antivirus: { name: string; count: number }[]; checked_at: string;
  urls?: { url: string; type: string; count: number }[]; third_party_domains?: { domain: string; count: number }[]; total?: number; total_urls?: number;
  antivirus_summary?: { total: number; found_pct: number | null; not_found_pct: number | null; free_pct: number | null } }
interface Strength { total: number; too_weak: number; weak: number; medium: number; strong: number }
interface Infection extends Rec { age_days: number | null; os: string | null; malware_path: string | null; antivirus: string[]; corporate_logins: number | null; personal_logins: number | null;
  top_logins: string[]; top_passwords: string[]; m365_last_signin: string | null; m365_active: boolean; failed_signins_30d: number }
interface DomainEvent { domain: string; who: string; infected_at: string; age_days: number; urls: string[]; likely_account: string[]; severity: string; total: number }
interface Progress { name: string; domains: string[]; addresses: number; checked: number; waiting: number; checked_24h: number; per_day: number; days_to_finish: number; failed_signin_accounts: number; last_check: string | null; enabled: boolean }
interface Detail {
  tiles: { stolen_credentials: number; accounts: number; important: number; for_sale: number; leaks: number; mentions: number; latest_infection: string | null; machines: number };
  accounts: Acct[]; domains: DomainSummary[]; own_domains: string[]; emails_checked?: number; infections?: Infection[]; progress?: Progress[]; domain_events?: DomainEvent[];
  imports: { id: number; filename: string; label: string | null; by: string; at: string; rows: number; accepted: number; skipped: number }[];
}
const CAT: Record<string, string> = { own: "your site", m365: "Microsoft 365", remote: "remote access / SSO", other: "other website" };

function AccountRecords({ account }: { account: string }) {
  const [rows, setRows] = useState<Rec[] | null>(null);
  useEffect(() => { api<{ records: Rec[] }>(`/darkweb/records?account=${encodeURIComponent(account)}`).then((d) => setRows(d.records)).catch(() => setRows([])); }, [account]);
  if (!rows) return <p className="muted small">Loading…</p>;
  return (
    <table className="compact" aria-label={`Stolen logins of ${account || "unknown account"}`}>
      <thead><tr><th>Site</th><th>Kind</th><th>Infected</th><th>Computer</th><th>IP</th><th>Detail</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}><td className="mono small">{r.site || r.site_host || "logins on the infected computer"}</td><td>{CAT[r.category] ?? r.category}</td>
            <td>{r.infected_at ? fmtDay(r.infected_at) : "unknown"}</td><td>{r.machine ?? ""}</td><td className="mono small">{r.ip ?? ""}</td>
            <td className="small">{r.details?.os ? `${r.details.os}; ${r.details.corporate_logins ?? 0} work and ${r.details.personal_logins ?? 0} personal logins on it; malware ${r.details.malware_path || "path unknown"}; antivirus ${(r.details.antivirus ?? []).join(", ") || "none found"}` : r.password_included ? "password in report (not stored here)" : ""}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

function ImportForm({ onDone }: { onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [label, setLabel] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  async function send() {
    if (!file) return;
    setBusy(true); setMsg("");
    try {
      const content = await file.text();
      const r = await api<{ rows: number; accepted: number; skipped: number }>("/darkweb/import", { method: "POST", body: { filename: file.name, label: label || null, content } });
      setMsg(`Imported ${r.accepted} of ${r.rows} rows (${r.skipped} skipped: not your accounts or sites, or empty).`);
      onDone();
    } catch (e) { setMsg((e as Error).message); } finally { setBusy(false); }
  }
  return (
    <div className="filters" aria-label="Import a report">
      <label>Report (CSV or JSON) <input type="file" accept=".csv,.json,.txt" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
      <label>Name <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Infostealer scan Dec 2026" /></label>
      <button type="button" disabled={!file || busy} onClick={send}>{busy ? "Importing…" : "Import"}</button>
      {msg && <span className="small">{msg}</span>}
    </div>
  );
}

function StrengthRow({ label, s }: { label: string; s?: Strength }) {
  if (!s || !s.total) return null;
  return <tr><td>{label}</td><td>{s.total}</td><td>{s.too_weak}</td><td>{s.weak}</td><td>{s.medium}</td><td>{s.strong}</td></tr>;
}

function DomainPanel({ s }: { s: DomainSummary }) {
  const av = s.antivirus_summary;
  return (
    <section aria-label={`Domain ${s.domain}`}>
      <h3>{s.domain} <span className="muted small">checked {ago(s.checked_at)}</span></h3>
      <div className="kpis" aria-label={`Infostealer summary ${s.domain}`}>
        <div className={`kpi${s.employees ? "" : " kpi-off"}`}><span className="kpi-label">Employee logins stolen</span><span className="kpi-value">{s.employees}</span><span className="kpi-sub">{s.last_employee ? `newest ${fmtDay(s.last_employee)} (${ago(s.last_employee)})` : "none"}</span></div>
        <div className={`kpi${s.users ? "" : " kpi-off"}`}><span className="kpi-label">User / customer logins</span><span className="kpi-value">{s.users}</span><span className="kpi-sub">{s.last_user ? `newest ${fmtDay(s.last_user)} (${ago(s.last_user)})` : "people who log in to your sites"}</span></div>
        <div className="kpi"><span className="kpi-label">Third parties</span><span className="kpi-value">{s.third_parties}</span><span className="kpi-sub">your addresses used on other sites</span></div>
        <div className="kpi"><span className="kpi-label">Total</span><span className="kpi-value">{s.total ?? s.employees + s.users + s.third_parties}</span><span className="kpi-sub">{s.total_urls ?? 0} affected URLs</span></div>
      </div>
      <div className="three-col">
        <div>
          <h4>Affected URLs</h4>
          <table className="compact" aria-label={`Affected URLs ${s.domain}`}>
            <thead><tr><th>URL</th><th>Whose login</th><th>Times</th></tr></thead>
            <tbody>{(s.urls ?? [...s.employee_urls.map((u) => ({ ...u, type: "employee" })), ...s.user_urls.map((u) => ({ ...u, type: "user" }))]).map((u) => (
              <tr key={`${u.type}:${u.url}`}><td className="mono small">{u.url}</td><td>{u.type === "employee" ? "employee" : u.type === "user" ? "user / customer" : u.type}</td><td>{u.count}</td></tr>))}</tbody>
          </table>
          <h4>Third-party sites with your addresses</h4>
          <table className="compact" aria-label={`Third-party domains ${s.domain}`}>
            <thead><tr><th>Domain</th><th>Times</th></tr></thead>
            <tbody>{(s.third_party_domains ?? []).map((t) => <tr key={t.domain}><td className="mono small">{t.domain}</td><td>{t.count}</td></tr>)}</tbody>
          </table>
        </div>
        <div>
          <h4>Malware families</h4>
          <table className="compact" aria-label={`Malware families ${s.domain}`}>
            <thead><tr><th>Infostealer</th><th>Computers</th></tr></thead>
            <tbody>{s.families.map((f) => <tr key={f.name}><td>{f.name}</td><td>{f.count}</td></tr>)}</tbody>
          </table>
          <h4>Antivirus on infected computers</h4>
          <table className="compact" aria-label={`Antivirus ${s.domain}`}>
            <thead><tr><th>Antivirus</th><th>Computers</th></tr></thead>
            <tbody>{s.antivirus.map((a) => <tr key={a.name}><td>{a.name}</td><td>{a.count}</td></tr>)}</tbody>
          </table>
          {av && av.total > 0 && <p className="muted small">{av.total} computers: antivirus found on {av.found_pct ?? "?"}%, none on {av.not_found_pct ?? "?"}%, free products {av.free_pct ?? "?"}%.</p>}
        </div>
        <div>
          <h4>Strength of captured passwords</h4>
          <table className="compact" aria-label={`Password strength ${s.domain}`}>
            <thead><tr><th></th><th>Total</th><th>Too weak</th><th>Weak</th><th>Medium</th><th>Strong</th></tr></thead>
            <tbody><StrengthRow label="Employees" s={s.employee_passwords} /><StrengthRow label="Users" s={s.user_passwords} /></tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

function Compromised({ rows }: { rows: Infection[] }) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("");
  const [only, setOnly] = useState<"" | "active" | "failed" | "recent">("");
  const view = rows.filter((r) => (!sev || r.severity === sev)
    && (!only || (only === "active" ? r.m365_active : only === "failed" ? r.failed_signins_30d > 0 : (r.age_days ?? 9999) <= 365))
    && (!q || `${r.account} ${r.machine ?? ""} ${r.os ?? ""} ${r.malware_path ?? ""}`.toLowerCase().includes(q.trim().toLowerCase())));
  return (
    <>
      <div className="filters">
        <label>Severity <select value={sev} onChange={(e) => setSev(e.target.value)}><option value="">All</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option></select></label>
        <label>Show <select value={only} onChange={(e) => setOnly(e.target.value as typeof only)}><option value="">All infections</option><option value="active">Account active in M365</option><option value="failed">With failed sign-ins</option><option value="recent">Infected in the last year</option></select></label>
        <label>Search <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="account, computer, OS, malware" /></label>
        <a className="btn-link ghost" href="/api/v1/darkweb/compromised.csv" download>Export CSV</a>
        <span className="small muted">{view.length} of {rows.length}</span>
      </div>
      <div className="table-wrap">
        <table className="compact" aria-label="Compromised accounts">
          <thead><tr><th>Account</th><th>Severity</th><th>Compromised</th><th>Age</th><th>Computer</th><th>Operating system</th><th>Malware path</th><th>Antivirus</th><th>IP</th>
            <th>Work / personal logins</th><th>Top logins (masked)</th><th>Top passwords (masked)</th><th>M365</th><th>Failed sign-ins 30 d</th></tr></thead>
          <tbody>
            {view.slice(0, 2000).map((r) => (
              <tr key={r.id}>
                <td className="mono small"><a href={`/darkweb/report?account=${encodeURIComponent(r.account)}`} title="Open the report for this account">{r.account}</a></td><td><span className={`sev sev-${r.severity}`}>{r.severity}</span></td>
                <td>{r.infected_at ? fmtDay(r.infected_at) : "unknown"}</td><td>{r.age_days !== null ? `${r.age_days} d` : ""}</td>
                <td>{r.machine ?? ""}</td><td className="small">{r.os ?? ""}</td><td className="mono small">{r.malware_path ?? ""}</td>
                <td className="small">{r.antivirus.join(", ") || (r.os ? "none found" : "")}</td><td className="mono small">{r.ip ?? ""}</td>
                <td>{r.corporate_logins ?? ""}{r.personal_logins !== null ? ` / ${r.personal_logins}` : ""}</td>
                <td className="mono small">{r.top_logins.join(" ")}</td><td className="mono small">{r.top_passwords.join(" ")}</td>
                <td>{r.m365_active ? <span className="pill">active</span> : r.m365_last_signin ? `last ${fmtDay(r.m365_last_signin)}` : "not seen"}</td>
                <td>{r.failed_signins_30d || ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function Infostealer() {
  const { me } = useAuth();
  const admin = can(me, "connectors.manage");
  const [d, setD] = useState<Detail | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const load = () => { api<Detail>("/darkweb/detail").then(setD).catch(() => setD(null)); };
  useEffect(load, []);
  if (!d) return null;
  const t = d.tiles;
  const accts = d.accounts.filter((a) => !q || `${a.subject} ${a.sites.join(" ")}`.toLowerCase().includes(q.trim().toLowerCase()));
  async function remove(id: number) {
    if (!window.confirm("Delete this import and its records?")) return;
    await api(`/darkweb/import/${id}`, { method: "DELETE" });
    load();
  }
  return (
    <>
      <h2>Stolen logins (infostealer malware)</h2>
      <p className="muted small">Breach checks above only cover public data breaches. Password-stealing malware on a computer (often a personal or home device) captures every login saved in its browser, and those logs are sold on dark web markets. This section shows that: a daily free domain summary (counts only) and the full detail of any report you import.</p>
      {(d.progress ?? []).map((p) => (
        <p key={p.name} className="small" aria-label="Lookup progress">Staff addresses: <strong>checked {p.checked} of {p.addresses}</strong>{p.waiting ? `, ${p.waiting} waiting (about ${p.days_to_finish} day(s) at ${p.per_day} a day, up to 120 an hour)` : ", all checked"}; accounts with failed sign-ins ({p.failed_signin_accounts}) first, then administrators, then every Microsoft 365 user. Each re-checked every 30 days.{p.last_check ? ` Last lookup ${ago(p.last_check)}.` : ""}</p>
      ))}
      <p><a className="btn-link" href="/darkweb/report">Open the full report (print or save as PDF)</a></p>
      {(d.domain_events?.length ?? 0) > 0 && (
        <>
          <h3>Newest infections seen for the domain</h3>
          <p className="muted small">From the daily domain summary. The free service does not say whose login it was; a staff infection found on the same day is shown as the likely match.</p>
          <table className="compact" aria-label="Domain infections">
            <thead><tr><th>Domain</th><th>Whose login</th><th>Newest infection</th><th>Age</th><th>Site</th><th>Likely account</th><th>Severity</th></tr></thead>
            <tbody>{d.domain_events!.map((x) => (
              <tr key={`${x.domain}:${x.who}`}><td>{x.domain}</td><td>{x.who === "employee" ? "employee" : "user / customer"} ({x.total})</td><td>{fmtDay(x.infected_at)}</td><td>{x.age_days} d</td>
                <td className="mono small">{x.urls.join(", ") || "not given"}</td><td className="mono small">{x.likely_account.join(", ") || "not named"}</td>
                <td><span className={`sev sev-${x.severity}`}>{x.severity}</span></td></tr>))}</tbody>
          </table>
        </>
      )}
      {(d.infections?.length ?? 0) > 0 && (<><h3>Compromised accounts ({d.infections!.length} infections)</h3><Compromised rows={d.infections!} /></>)}
      {(d.progress?.length ?? 0) > 0 && (d.infections?.length ?? 0) === 0 && <p className="muted">No staff address found on an infected computer so far.</p>}
      {d.domains.map((s) => <DomainPanel key={s.domain} s={s} />)}
      {d.domains.length === 0 && <p className="muted small">Infostealer check not set up: an administrator adds "Hudson Rock infostealer check (free, no key)" under Integrations, Add integration (only the domain name and your own staff addresses are sent).</p>}
      {(d.emails_checked ?? 0) > 0 && <p className="muted small">{d.emails_checked} staff addresses checked one by one against infostealer logs (each re-checked every 30 days).</p>}
      {(t.stolen_credentials > 0 || t.for_sale > 0 || t.leaks > 0) && (
        <div className="kpis" aria-label="Imported dark web detail">
          <div className={`kpi${t.important ? "" : " kpi-off"}`}><span className="kpi-label">Work logins stolen</span><span className="kpi-value">{t.important}</span><span className="kpi-sub">accounts with Microsoft 365, your own sites or remote access</span></div>
          <div className="kpi"><span className="kpi-label">Stolen logins</span><span className="kpi-value">{t.stolen_credentials}</span><span className="kpi-sub">{t.accounts} accounts, {t.machines} computers{t.latest_infection ? `, newest ${fmtDay(t.latest_infection)}` : ""}</span></div>
          <div className={`kpi${t.for_sale ? "" : " kpi-off"}`}><span className="kpi-label">For sale</span><span className="kpi-value">{t.for_sale}</span><span className="kpi-sub">access offered on markets</span></div>
          <div className="kpi"><span className="kpi-label">Leaks and mentions</span><span className="kpi-value">{t.leaks + t.mentions}</span><span className="kpi-sub">from imported reports</span></div>
        </div>
      )}
      {d.accounts.length > 0 && (
        <>
          <div className="filters"><label>Filter <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="account or site" /></label>
            <a className="btn-link ghost" href="/api/v1/darkweb/export.csv" download>Export CSV</a></div>
          <div className="table-wrap">
            <table aria-label="Stolen logins by account">
              <thead><tr><th>Account (click for detail)</th><th>Severity</th><th>Sites</th><th>Newest infection</th><th>Computers</th></tr></thead>
              <tbody>
                {accts.slice(0, 1000).map((a) => (
                  <Fragment key={a.subject}>
                    <tr className="clickable" onClick={() => setOpen(open === a.subject ? null : a.subject)}>
                      <td className="mono small">{a.subject}</td><td><span className={`sev sev-${a.severity}`}>{a.severity}</span></td>
                      <td className="small">{a.sites.length ? `${a.count}: ${a.sites.slice(0, 3).join(", ")}${a.sites.length > 3 ? " …" : ""}` : `${a.count} infected computer(s); site not given by the free service`}</td>
                      <td>{a.latest ? fmtDay(a.latest) : "unknown"}</td><td className="small">{a.machines.join(", ")}</td>
                    </tr>
                    {open === a.subject && (
                      <tr><td colSpan={5}>
                        <AccountRecords account={a.account} />
                        <p className="muted small">What to do: reset the password and revoke sessions now, remove unknown MFA methods, have the infected computer cleaned or reinstalled, and change every password saved in its browser.</p>
                      </td></tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <h3>Imported reports</h3>
      <p className="muted small">Load the full report of a dark web or infostealer service (CSV or JSON with columns such as email or login, url, infection date, computer, source). Only rows for {d.own_domains.length ? d.own_domains.join(", ") : "your domains"} are kept; passwords are never stored. Work logins become findings on Alerts (DW-03), access for sale DW-04.</p>
      {admin ? <ImportForm onDone={load} /> : <p className="muted small">An administrator can import a report.</p>}
      {d.imports.length > 0 && (
        <table className="compact" aria-label="Imports">
          <thead><tr><th>Report</th><th>Imported</th><th>Rows kept</th><th>Skipped</th><th></th></tr></thead>
          <tbody>
            {d.imports.map((i) => (
              <tr key={i.id}><td>{i.label ?? i.filename}</td><td title={fmtDateTime(i.at)}>{ago(i.at)} by {i.by}</td><td>{i.accepted} of {i.rows}</td><td>{i.skipped}</td>
                <td>{admin && <button type="button" className="ghost" onClick={() => remove(i.id)}>Delete</button>}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
