import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { fmtDateTime } from "../time";

// Settings: the organisation's name and working hours (editable, audited), the settings that live on the server
// (read-only, with where to change them) and links to the other admin pages.

interface Organisation { name: string; work_start: number; work_end: number; work_days: number[]; updated_at: string | null }
interface PlatformSetting { group: string; label: string; value: string; env: string }
interface Page { organisation: Organisation; platform: PlatformSetting[]; site_env: string }

const DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const hh = (h: number) => `${String(h).padStart(2, "0")}:00`;

function OrganisationForm({ org, onSaved }: { org: Organisation; onSaved: (p: Page) => void }) {
  const [d, setD] = useState(org);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const toggle = (n: number) => setD({ ...d, work_days: d.work_days.includes(n) ? d.work_days.filter((x) => x !== n) : [...d.work_days, n].sort() });
  const changed = JSON.stringify({ ...d, updated_at: null }) !== JSON.stringify({ ...org, updated_at: null });
  const save = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(""); setMsg("");
    api<Page>("/settings/organisation", { method: "PUT", body: { name: d.name, work_start: d.work_start, work_end: d.work_end, work_days: d.work_days } })
      .then((p) => { onSaved(p); setD(p.organisation); setMsg("Saved"); })
      .catch((x: Error) => setError(x.message)).finally(() => setBusy(false));
  };
  return (
    <form onSubmit={save} aria-label="Organisation settings">
      <label>Organisation name <input value={d.name} maxLength={100} onChange={(e) => setD({ ...d, name: e.target.value })} /></label>
      <fieldset>
        <legend>Working hours</legend>
        <p className="muted small" style={{ marginTop: 0 }}>Used by the “Admin activity out of hours” hunt. Times are in the console's time zone.</p>
        <div className="row">
          <label>From
            <select value={d.work_start} onChange={(e) => setD({ ...d, work_start: Number(e.target.value) })}>
              {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{hh(h)}</option>)}
            </select>
          </label>
          <label>To
            <select value={d.work_end} onChange={(e) => setD({ ...d, work_end: Number(e.target.value) })}>
              {Array.from({ length: 24 }, (_, h) => h + 1).map((h) => <option key={h} value={h}>{h === 24 ? "24:00" : hh(h)}</option>)}
            </select>
          </label>
        </div>
        <div className="row" role="group" aria-label="Working days">
          {DAY_NAMES.map((n, i) => (
            <label key={n} className="check"><input type="checkbox" checked={d.work_days.includes(i + 1)} onChange={() => toggle(i + 1)} /> {n.slice(0, 3)}</label>
          ))}
        </div>
      </fieldset>
      {d.work_end <= d.work_start && <p className="error">Working hours must end after they start.</p>}
      {d.work_days.length === 0 && <p className="error">Pick at least one working day.</p>}
      {error && <p role="alert" className="error">{error}</p>}
      <div className="row">
        <button type="submit" disabled={busy || !changed || d.work_end <= d.work_start || d.work_days.length === 0}>{busy ? "Saving…" : "Save"}</button>
        {msg && !changed && <span className="muted small" role="status">{msg}</span>}
        {org.updated_at && <span className="muted small">Last changed {fmtDateTime(org.updated_at)}</span>}
      </div>
    </form>
  );
}

const ADMIN_LINKS: { to: string; label: string; about: string }[] = [
  { to: "/admin/users", label: "Users and roles", about: "Accounts, roles and sign-in resets" },
  { to: "/integrations", label: "Integrations and Internet access", about: "Connected tools, feeds and approved hosts" },
  { to: "/admin/ai", label: "AI", about: "Local models and what AI may do" },
  { to: "/incidents", label: "Escalation timers", about: "On the Incidents page" },
  { to: "/admin/health", label: "Platform health", about: "Service status and platform alerts" },
  { to: "/admin/audit", label: "Audit log", about: "Every change, including these settings" },
];

export function Settings() {
  const [page, setPage] = useState<Page | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Page>("/settings").then(setPage).catch((x: Error) => setError(x.message)); }, []);
  const groups = page ? [...new Set(page.platform.map((p) => p.group))] : [];
  return (
    <>
      <h1>Settings</h1>
      {error && <p role="alert" className="error">{error}</p>}
      {page && (
        <>
          <section className="card" aria-label="Organisation">
            <h2 style={{ marginTop: 0 }}>Organisation</h2>
            <OrganisationForm org={page.organisation} onSaved={setPage} />
          </section>

          <section className="card" aria-label="Server settings">
            <h2 style={{ marginTop: 0 }}>Server settings</h2>
            <p className="muted small">
              These come from <span className="mono">{page.site_env}</span> on the Cyber Sentinel server. To change one, set the
              variable shown there and run <span className="mono">deploy/steps/30-app.sh</span>. Settings without a variable are fixed.
            </p>
            <div className="table-wrap">
              <table className="compact" aria-label="Server settings">
                <thead><tr><th>Area</th><th>Setting</th><th>Value</th><th>Variable</th></tr></thead>
                <tbody>
                  {groups.flatMap((g) => page.platform.filter((p) => p.group === g).map((p, i) => (
                    <tr key={`${g}-${p.label}`}>
                      <td>{i === 0 ? g : ""}</td>
                      <td>{p.label}</td>
                      <td><strong>{p.value}</strong></td>
                      <td className="mono small">{p.env || <span className="muted">fixed</span>}</td>
                    </tr>
                  )))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="card" aria-label="Other settings">
            <h2 style={{ marginTop: 0 }}>Elsewhere</h2>
            <ul className="settings-links">
              {ADMIN_LINKS.map((l) => <li key={l.to}><Link to={l.to}>{l.label}</Link> <span className="muted small">{l.about}</span></li>)}
            </ul>
          </section>
        </>
      )}
    </>
  );
}
