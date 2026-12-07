import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import { fmtDay } from "../time";

// Printable Dark Web exposure report (whole organisation, or one account with ?account=). Print or save as PDF from
// the browser. The organisation's own logo is shown (public/brand/customer-logo.png); no other branding.

interface Infection {
  id: number; account: string; severity: string; infected_at: string | null; age_days: number | null; machine: string | null; os: string | null;
  malware_path: string | null; antivirus: string[]; ip: string | null; corporate_logins: number | null; personal_logins: number | null;
  top_logins: string[]; m365_active: boolean; m365_last_signin: string | null; failed_signins_30d: number; site: string; site_host: string;
}
interface DomainEvent { domain: string; who: string; infected_at: string; age_days: number; urls: string[]; likely_account: string[]; severity: string; total: number }
interface DomainSummary {
  domain: string; employees: number; users: number; third_parties: number; last_employee: string | null; last_user: string | null; checked_at: string;
  urls?: { url: string; type: string; count: number }[]; third_party_domains?: { domain: string; count: number }[]; families: { name: string; count: number }[];
  antivirus: { name: string; count: number }[];
}
interface Detail {
  infections?: Infection[]; domains: DomainSummary[]; domain_events?: DomainEvent[]; own_domains: string[];
  progress?: { addresses: number; checked: number }[];
  tiles: { for_sale: number; leaks: number };
}
interface Exposure { checked: number; exposed: number; accounts: { account: string; severity: string; breaches: { name: string; date: string; data: string }[] }[] }

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const STEPS = [
  "Reset the account's password now, even if the infection is old, unless it has certainly been changed since.",
  "Revoke all sign-in sessions (Entra ID, the user, Revoke sessions) and remove MFA methods the user does not recognise.",
  "Clean or reinstall the infected computer before it is used for work again; it is often a personal or home device.",
  "Change every password that was saved in that computer's browser, work and personal.",
  "Review the account's sign-ins and mailbox rules since the infection date.",
];

function why(r: Infection): string {
  return `Password-stealing malware (an infostealer) ran on ${r.machine ?? "a computer"} that held this account. Such malware copies every password, cookie and session saved in the browser and sells them on dark web markets. `
    + `${r.corporate_logins ? `${r.corporate_logins} work login(s) were on that computer. ` : ""}`
    + (r.m365_active ? "The account is still active in Microsoft 365, so a password that was not changed since gives direct access. " : "")
    + (r.failed_signins_30d ? `It also had ${r.failed_signins_30d} failed sign-in(s) in the last 30 days, which may be someone trying the stolen password.` : "");
}

function firstStep(r: Infection): string {
  if ((r.age_days ?? 0) <= 30) return "Reset the password and revoke sessions today; isolate the computer";
  if (r.m365_active) return "Confirm the password was changed after " + (r.infected_at ? fmtDay(r.infected_at) : "the infection") + "; if not, reset it and revoke sessions";
  return "Confirm the account is disabled or its password changed since the infection";
}

export function Page({ title, sub, org, children, n, kind = "DARK WEB EXPOSURE" }: { title: string; sub?: string; org: string; children: React.ReactNode; n: string; kind?: string }) {
  return (
    <section className="rp-page">
      <header className="rp-head"><img src="/brand/customer-logo.png" alt="" onError={(e) => { (e.target as HTMLImageElement).style.display = "none"; }} /><span>{kind} · {new Date().toLocaleDateString([], { month: "long", year: "numeric" }).toUpperCase()}</span></header>
      <h2>{title}</h2>
      {sub && <p className="rp-sub">{sub}</p>}
      {children}
      <footer className="rp-foot"><span>{org} · {title.toLowerCase()}</span><span>{n}</span></footer>
    </section>
  );
}

export function DarkWebReport() {
  const params = new URLSearchParams(window.location.search);
  const only = params.get("account")?.toLowerCase() ?? "";
  const [d, setD] = useState<Detail | null>(null);
  const [e, setE] = useState<Exposure | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<Detail>("/darkweb/detail").then(setD).catch((x: Error) => setError(x.message));
    api<Exposure>("/identity/exposure").then(setE).catch(() => setE(null));
  }, []);
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!d) return <p className="muted">Preparing the report…</p>;

  const org = d.own_domains[0] ?? d.domains[0]?.domain ?? "your organisation";
  const rows = (d.infections ?? []).filter((r) => !only || r.account === only)
    .sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0) || (a.age_days ?? 1e9) - (b.age_days ?? 1e9));
  const accounts = [...new Set(rows.map((r) => r.account))];
  const events = only ? [] : (d.domain_events ?? []);
  const breaches = (e?.accounts ?? []).filter((a) => !only || a.account === only);
  const count = (s: string) => rows.filter((r) => r.severity === s).length;
  const worst = rows[0]?.severity ?? events.map((x) => x.severity).sort((a, b) => RANK[b] - RANK[a])[0] ?? (breaches.length ? "medium" : "low");
  const status = { critical: "Act now", high: "At risk", medium: "Needs attention", low: "No exposure found" }[worst] ?? "Needs attention";
  const prog = d.progress?.[0];
  const today = new Date().toLocaleDateString([], { day: "numeric", month: "long", year: "numeric" });
  let n = 1;
  const pg = () => `Section ${n++}`;

  return (
    <div className="report">
      <style>{CSS}</style>
      <div className="rp-tools no-print"><button type="button" onClick={() => window.print()}>Print / save as PDF</button> <a href="/darkweb">Back to Dark Web Monitoring</a></div>

      <section className="rp-page rp-cover">
        <div className="rp-cover-top"><span>CONFIDENTIAL</span><span>{today.toUpperCase()}</span></div>
        <img className="rp-logo" src="/brand/customer-logo.png" alt="" onError={(x) => { (x.target as HTMLImageElement).style.display = "none"; }} />
        <p className="rp-kicker">DARK WEB MONITORING</p>
        <h1>DARK WEB EXPOSURE<br />REPORT</h1>
        <div className="rp-rule" />
        <p className="rp-org">{only || org}</p>
        <p className="rp-org-sub">{only ? `account of ${org}` : d.own_domains.join(", ")}</p>
        <div className={`rp-score sev-${worst}`}><strong>{accounts.length}</strong><span>{accounts.length === 1 ? "compromised account" : "compromised accounts"}<br /><b>{status}</b></span></div>
        <div className="rp-cover-foot"><div><small>Prepared by</small>Security operations</div><div><small>Prepared for</small>{org}</div><div><small>Date</small>{today}</div></div>
      </section>

      <Page title="Where you stand" sub={rows.length ? `${accounts.length} account(s) found on computers infected by password-stealing malware.` : "No staff account found on an infected computer."} org={org} n={pg()}>
        <div className="rp-tiles">
          <div><strong>{accounts.length}</strong>Compromised accounts</div>
          <div><strong>{rows.length}</strong>Infected computers</div>
          <div className="sev-critical"><strong>{count("critical")}</strong>Critical (last 30 days)</div>
          <div className="sev-high"><strong>{count("high")}</strong>High (last year)</div>
          <div className="sev-medium"><strong>{count("medium")}</strong>Medium (older)</div>
          {!only && <div><strong>{breaches.length}</strong>In public breaches</div>}
        </div>
        {!only && <table className="rp-table"><tbody>
          {prog && <tr><td>Staff addresses checked against infostealer logs</td><td>{prog.checked} of {prog.addresses}</td></tr>}
          <tr><td>Accounts checked against public breaches</td><td>{e?.checked ?? 0}</td></tr>
          {d.domains.map((s) => <tr key={s.domain}><td>Logins of {s.domain} in infostealer logs (employees / users / third parties)</td><td>{s.employees} / {s.users} / {s.third_parties}</td></tr>)}
          <tr><td>Access offered for sale, leaks (imported reports)</td><td>{d.tiles.for_sale} / {d.tiles.leaks}</td></tr>
        </tbody></table>}
        <p className="rp-note">Severity depends on how recent the infection is: critical within 30 days, high within a year, medium when older. An old infection still matters if the password was never changed.</p>
      </Page>

      {rows.length > 0 && (
        <Page title="What to fix first" sub="In priority order. The most important fixes are at the top." org={org} n={pg()}>
          <table className="rp-table rp-fix">
            <thead><tr><th>#</th><th>Account</th><th>Priority</th><th>Infected</th><th>First step</th></tr></thead>
            <tbody>{rows.map((r, i) => (
              <tr key={r.id}><td>{i + 1}</td><td><b>{r.account}</b><br /><small>{r.machine ?? "computer not named"}</small></td>
                <td><span className={`rp-pill sev-${r.severity}`}>{r.severity.toUpperCase()}</span></td>
                <td>{r.infected_at ? fmtDay(r.infected_at) : "unknown"}<br /><small>{r.age_days !== null ? `${r.age_days} days ago` : ""}</small></td>
                <td>{firstStep(r)}</td></tr>))}</tbody>
          </table>
        </Page>
      )}

      {rows.length > 0 && (
        <Page title="Detailed findings" sub="What we found, why it matters and how to fix it." org={org} n={pg()}>
          {rows.map((r, i) => (
            <article key={r.id} className="rp-card">
              <div className="rp-card-head"><span className="rp-num">{i + 1}</span><b>{r.account}</b><span className={`rp-pill sev-${r.severity}`}>{r.severity.toUpperCase()}</span></div>
              <h4>WHAT WE FOUND</h4>
              <table className="rp-kv"><tbody>
                <tr><td>Compromised</td><td>{r.infected_at ? `${fmtDay(r.infected_at)} (${r.age_days} days ago)` : "date unknown"}</td></tr>
                <tr><td>Computer</td><td>{r.machine ?? "not named"}{r.os ? `, ${r.os}` : ""}</td></tr>
                <tr><td>Malware location</td><td className="mono">{r.malware_path || "not given"}</td></tr>
                <tr><td>Antivirus</td><td>{r.antivirus.join(", ") || "none found on the computer"}</td></tr>
                <tr><td>Computer address</td><td className="mono">{r.ip ?? "not given"}</td></tr>
                <tr><td>Logins on the computer</td><td>{r.corporate_logins ?? 0} work, {r.personal_logins ?? 0} personal</td></tr>
                {r.top_logins.length > 0 && <tr><td>Other accounts on it (masked)</td><td className="mono">{r.top_logins.join(", ")}</td></tr>}
                <tr><td>Microsoft 365</td><td>{r.m365_active ? "active (signed in within 30 days)" : r.m365_last_signin ? `last sign-in ${fmtDay(r.m365_last_signin)}` : "no recent sign-in seen"}{r.failed_signins_30d ? `; ${r.failed_signins_30d} failed sign-ins in 30 days` : ""}</td></tr>
              </tbody></table>
              <h4>WHY IT MATTERS</h4>
              <p>{why(r)}</p>
              <h4>HOW TO FIX IT</h4>
              <ol>{STEPS.map((s) => <li key={s}>{s}</li>)}</ol>
            </article>
          ))}
        </Page>
      )}

      {(events.length > 0 || (!only && d.domains.length > 0)) && (
        <Page title="Domain exposure" sub="What the infostealer logs show for the whole domain (the free service does not name these accounts)." org={org} n={pg()}>
          {events.length > 0 && <table className="rp-table">
            <thead><tr><th>Domain</th><th>Whose login</th><th>Newest infection</th><th>Site</th><th>Likely account</th><th>Priority</th></tr></thead>
            <tbody>{events.map((x) => (
              <tr key={`${x.domain}:${x.who}`}><td>{x.domain}</td><td>{x.who === "employee" ? "employee" : "user / customer"} ({x.total})</td>
                <td>{fmtDay(x.infected_at)}<br /><small>{x.age_days} days ago</small></td><td className="mono">{x.urls.join(", ") || "not given"}</td>
                <td>{x.likely_account.join(", ") || "not named"}</td><td><span className={`rp-pill sev-${x.severity}`}>{x.severity.toUpperCase()}</span></td></tr>))}</tbody>
          </table>}
          {d.domains.map((s) => (
            <Fragment key={s.domain}>
              <h3>{s.domain}</h3>
              <div className="rp-cols">
                <table className="rp-table"><thead><tr><th>Affected URL</th><th>Whose</th><th>Times</th></tr></thead>
                  <tbody>{(s.urls ?? []).map((u) => <tr key={`${u.type}${u.url}`}><td className="mono">{u.url}</td><td>{u.type}</td><td>{u.count}</td></tr>)}</tbody></table>
                <table className="rp-table"><thead><tr><th>Third-party site</th><th>Times</th></tr></thead>
                  <tbody>{(s.third_party_domains ?? []).map((t) => <tr key={t.domain}><td className="mono">{t.domain}</td><td>{t.count}</td></tr>)}</tbody></table>
                <table className="rp-table"><thead><tr><th>Malware family</th><th>Computers</th></tr></thead>
                  <tbody>{s.families.map((f) => <tr key={f.name}><td>{f.name}</td><td>{f.count}</td></tr>)}</tbody></table>
              </div>
            </Fragment>
          ))}
        </Page>
      )}

      {breaches.length > 0 && (
        <Page title="Public data breaches" sub="Accounts found in public breach data (a different source from infostealer logs)." org={org} n={pg()}>
          <table className="rp-table"><thead><tr><th>Account</th><th>Priority</th><th>Breaches</th></tr></thead>
            <tbody>{breaches.map((a) => (
              <tr key={a.account}><td>{a.account}</td><td><span className={`rp-pill sev-${a.severity}`}>{a.severity.toUpperCase()}</span></td>
                <td>{a.breaches.map((b) => `${b.name} (${b.date || "date unknown"}): ${(b.data || "").split(";").filter(Boolean).slice(0, 4).join(", ")}`).join("; ")}</td></tr>))}</tbody>
          </table>
        </Page>
      )}

      <Page title="Next steps" org={org} n={pg()}>
        <ol className="rp-next">
          <li>Work through "What to fix first" from the top; confirm each password reset with the account owner.</li>
          <li>Require MFA for every account and block legacy sign-in, so a stolen password alone is not enough.</li>
          <li>Do not let staff save work passwords in personal browsers; use a password manager and managed devices.</li>
          <li>Keep endpoint protection on every computer that is used for work, including home devices.</li>
          <li>The console re-checks every staff address every 30 days and raises new findings on Alerts automatically.</li>
        </ol>
      </Page>
    </div>
  );
}

export const CSS = `
.report { background:#e9edf3; padding:16px 0; color:#1c2533; }
.report .rp-tools { max-width:210mm; margin:0 auto 12px; display:flex; gap:12px; align-items:center; }
.rp-page { background:#fff; width:210mm; min-height:297mm; margin:0 auto 16px; padding:16mm 16mm 22mm; box-sizing:border-box; position:relative; font-family:Inter,system-ui,sans-serif; font-size:10.5pt; }
.rp-head { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #e3e7ee; padding-bottom:6mm; margin-bottom:8mm; font-size:8pt; letter-spacing:.12em; color:#6b778a; }
.rp-head img { height:12mm; }
.rp-page h2 { font-size:22pt; letter-spacing:.04em; text-transform:uppercase; margin:0 0 2mm; color:#1c2533; font-weight:600; }
.rp-sub { color:#5b6678; margin:0 0 8mm; }
.rp-foot { position:absolute; left:16mm; right:16mm; bottom:10mm; display:flex; justify-content:space-between; font-size:8pt; color:#8a95a6; border-top:1px solid #eef1f5; padding-top:3mm; }
.rp-cover { background:linear-gradient(160deg,#fff 55%,#fbe6f1); display:flex; flex-direction:column; }
.rp-cover-top { display:flex; justify-content:space-between; font-size:8pt; letter-spacing:.15em; color:#6b778a; }
.rp-logo { width:70mm; margin:30mm 0 12mm; }
.rp-kicker { letter-spacing:.2em; font-size:9pt; color:#c2397f; margin:0; }
.rp-cover h1 { font-size:32pt; line-height:1.1; letter-spacing:.03em; margin:4mm 0 6mm; font-weight:600; }
.rp-rule { width:24mm; height:2px; background:#c2397f; margin-bottom:8mm; }
.rp-org { font-size:15pt; margin:0; } .rp-org-sub { color:#6b778a; margin:1mm 0 10mm; }
.rp-score { display:inline-flex; gap:5mm; align-items:center; border:1px solid #e3e7ee; border-radius:4mm; padding:4mm 6mm; align-self:flex-start; }
.rp-score strong { font-size:28pt; } .rp-score span { font-size:9pt; color:#5b6678; }
.rp-cover-foot { margin-top:auto; display:flex; gap:18mm; border-top:1px solid #e3e7ee; padding-top:5mm; font-size:9.5pt; }
.rp-cover-foot small { display:block; color:#8a95a6; font-size:7.5pt; letter-spacing:.08em; }
.rp-tiles { display:grid; grid-template-columns:repeat(3,1fr); gap:4mm; margin-bottom:8mm; }
.rp-tiles div { border:1px solid #e3e7ee; border-radius:3mm; padding:4mm; font-size:9pt; color:#5b6678; }
.rp-tiles strong { display:block; font-size:20pt; color:#1c2533; }
.rp-table { width:100%; border-collapse:collapse; font-size:9pt; margin-bottom:6mm; }
.rp-table th { background:#1f3a5f; color:#fff; text-align:left; padding:2.5mm; font-weight:600; }
.rp-table td { border-bottom:1px solid #e9edf3; padding:2.5mm; vertical-align:top; }
.rp-table small, .rp-card small { color:#6b778a; }
.rp-pill { display:inline-block; border:1px solid currentColor; border-radius:3mm; padding:.5mm 2.5mm; font-size:7.5pt; font-weight:700; letter-spacing:.05em; }
.report .sev-critical { color:#b4232c; } .report .sev-high { color:#c2410c; } .report .sev-medium { color:#a16207; } .report .sev-low { color:#15803d; }
.rp-tiles .sev-critical strong { color:#b4232c; } .rp-tiles .sev-high strong { color:#c2410c; } .rp-tiles .sev-medium strong { color:#a16207; }
.rp-card { border:1px solid #e3e7ee; border-left:3px solid #c2397f; border-radius:2mm; padding:4mm 5mm; margin-bottom:5mm; break-inside:avoid; }
.rp-card-head { display:flex; gap:3mm; align-items:center; margin-bottom:2mm; } .rp-card-head .rp-pill { margin-left:auto; }
.rp-num { width:6mm; height:6mm; border-radius:50%; border:1px solid #8a95a6; display:inline-flex; align-items:center; justify-content:center; font-size:8pt; }
.rp-card h4 { font-size:7.5pt; letter-spacing:.15em; color:#6b778a; margin:3mm 0 1mm; }
.rp-card p, .rp-card ol { margin:0; font-size:9.5pt; } .rp-card ol { padding-left:5mm; }
.rp-kv td { padding:.8mm 3mm .8mm 0; font-size:9pt; vertical-align:top; } .rp-kv td:first-child { color:#6b778a; white-space:nowrap; }
.rp-cols { display:grid; grid-template-columns:1.4fr 1fr 1fr; gap:4mm; }
.rp-note { color:#5b6678; font-size:9pt; } .rp-next li { margin-bottom:3mm; }
.report .mono { font-family:ui-monospace,monospace; font-size:8.5pt; word-break:break-all; }
@media print {
  @page { size:A4; margin:0; }
  body { background:#fff !important; }
  .sidebar, .topbar, .no-print { display:none !important; }
  .report { background:#fff; padding:0; }
  .rp-page { margin:0; break-after:page; box-shadow:none; }
  .rp-page:last-child { break-after:auto; }
}
`;
