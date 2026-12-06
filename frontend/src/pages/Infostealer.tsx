import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDate, fmtDateTime } from "../time";

// Stolen logins (infostealer malware), access for sale, leaks and mentions: from an imported report and the free
// infostealer domain summary. Passwords in a report are never stored.

interface Rec { id: number; kind: string; account: string; site: string; site_host: string; category: string; severity: string; infected_at: string | null;
  machine: string | null; ip: string | null; venue: string | null; status: string | null; password_included: boolean;
  details?: { os?: string; malware_path?: string; antivirus?: string[]; corporate_logins?: number; personal_logins?: number } }
interface Acct { account: string; subject: string; severity: string; sites: string[]; categories: string[]; latest: string | null; machines: string[]; count: number }
interface DomainSummary { domain: string; employees: number; users: number; third_parties: number; last_employee: string | null; last_user: string | null;
  employee_urls: { url: string; count: number }[]; user_urls: { url: string; count: number }[]; families: { name: string; count: number }[];
  employee_passwords: { total: number; too_weak: number; weak: number; medium: number; strong: number }; antivirus: { name: string; count: number }[]; checked_at: string }
interface Detail {
  tiles: { stolen_credentials: number; accounts: number; important: number; for_sale: number; leaks: number; mentions: number; latest_infection: string | null; machines: number };
  accounts: Acct[]; domains: DomainSummary[]; own_domains: string[]; emails_checked?: number;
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
            <td>{r.infected_at ? fmtDate(r.infected_at) : "unknown"}</td><td>{r.machine ?? ""}</td><td className="mono small">{r.ip ?? ""}</td>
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
      {d.domains.map((s) => (
        <div key={s.domain}>
          <div className="kpis" aria-label={`Infostealer summary ${s.domain}`}>
            <div className={`kpi${s.employees ? "" : " kpi-off"}`}><span className="kpi-label">Employee logins stolen</span><span className="kpi-value">{s.employees}</span><span className="kpi-sub">{s.domain}{s.last_employee ? `, newest infection ${fmtDate(s.last_employee)}` : ""}</span></div>
            <div className={`kpi${s.users ? "" : " kpi-off"}`}><span className="kpi-label">User / customer logins</span><span className="kpi-value">{s.users}</span><span className="kpi-sub">{s.last_user ? `newest ${fmtDate(s.last_user)}` : "people who log in to your sites"}</span></div>
            <div className="kpi"><span className="kpi-label">Third parties</span><span className="kpi-value">{s.third_parties}</span><span className="kpi-sub">your addresses on other sites</span></div>
            <div className="kpi"><span className="kpi-label">Weak employee passwords</span><span className="kpi-value">{s.employee_passwords.too_weak + s.employee_passwords.weak}</span><span className="kpi-sub">of {s.employee_passwords.total} captured</span></div>
          </div>
          {s.employee_urls.length > 0 && <p className="small">Login pages in employee logs: {s.employee_urls.slice(0, 8).map((u) => `${u.url} (${u.count})`).join(", ")}</p>}
          {s.families.length > 0 && <p className="muted small">Malware: {s.families.map((f) => `${f.name} ${f.count}`).join(", ")}. Antivirus on infected computers: {s.antivirus.map((a) => `${a.name} ${a.count}`).join(", ") || "unknown"}. Checked {ago(s.checked_at)}.</p>}
        </div>
      ))}
      {d.domains.length === 0 && <p className="muted small">Infostealer check not set up: an administrator adds "Hudson Rock infostealer check (free, no key)" under Integrations, Add integration (only the domain name and your own staff addresses are sent).</p>}
      {(d.emails_checked ?? 0) > 0 && <p className="muted small">{d.emails_checked} staff addresses checked one by one against infostealer logs (each re-checked every 30 days).</p>}
      {(t.stolen_credentials > 0 || t.for_sale > 0 || t.leaks > 0) && (
        <div className="kpis" aria-label="Imported dark web detail">
          <div className={`kpi${t.important ? "" : " kpi-off"}`}><span className="kpi-label">Work logins stolen</span><span className="kpi-value">{t.important}</span><span className="kpi-sub">accounts with Microsoft 365, your own sites or remote access</span></div>
          <div className="kpi"><span className="kpi-label">Stolen logins</span><span className="kpi-value">{t.stolen_credentials}</span><span className="kpi-sub">{t.accounts} accounts, {t.machines} computers{t.latest_infection ? `, newest ${fmtDate(t.latest_infection)}` : ""}</span></div>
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
                      <td className="small">{a.count}: {a.sites.slice(0, 3).join(", ")}{a.sites.length > 3 ? " …" : ""}</td>
                      <td>{a.latest ? fmtDate(a.latest) : "unknown"}</td><td className="small">{a.machines.join(", ")}</td>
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
