import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Active Directory security assessment (module 7). The collector reads the directory over LDAPS, read-only; this page
// shows the latest result. The Password Audit page shows the password findings of the same assessment.

export interface AdObject { name: string; dn?: string; info?: string }
export interface AdFinding {
  check_id: string; category: string; severity: string; title: string; count: number; summary: string;
  recommendation: string; objects: AdObject[]; previous_count: number | null;
}
export interface AdAssessment {
  id: number; status: string; trigger: string; requested_by: string; requested_at: string; started_at: string | null;
  finished_at: string | null; domain: string | null; dc: string | null; score: number | null;
  counts: Record<string, number>; error: string | null;
}
export interface AdSummary {
  config: { enabled: boolean; dcs: string; domain: string; protocol: string; encrypted: boolean; account_set: boolean; interval_hours: number;
            stale_days: number; status: { last_error: string | null } | null };
  latest: AdAssessment | null; findings: AdFinding[]; active: AdAssessment | null; last_run: AdAssessment | null;
  history: AdAssessment[];
}

const CATEGORIES: Record<string, string> = {
  privileged: "Privileged accounts", kerberos: "Kerberos", delegation: "Delegation", password: "Passwords",
  hygiene: "Hygiene", configuration: "Domain configuration",
};

function scoreClass(s: number | null): string {
  if (s === null) return "idle";
  return s >= 80 ? "good" : s >= 50 ? "warn" : "bad";
}

function Change({ f }: { f: AdFinding }) {
  if (f.previous_count === null) return null;
  const d = f.count - f.previous_count;
  if (d === 0) return <span className="muted small">no change</span>;
  return <span className={`small ${d > 0 ? "error" : "good-text"}`}>{d > 0 ? `+${d}` : d} since last run</span>;
}

export function FindingList({ findings, empty }: { findings: AdFinding[]; empty: string }) {
  const [more, setMore] = useState<Record<string, boolean>>({});
  if (findings.length === 0) return <p className="muted">{empty}</p>;
  return (
    <div className="findings">
      {findings.map((f) => {
        const shown = more[f.check_id] ? f.objects : f.objects.slice(0, 25);
        return (
          <details key={f.check_id} className={`finding sev-${f.severity}`}>
            <summary>
              <span className="sev">{f.severity}</span>
              <span className="finding-title">{f.title}</span>
              {f.count > 0 && <span className="pill">{f.count.toLocaleString("en-US")}</span>}
              <Change f={f} />
            </summary>
            <p>{f.summary}</p>
            <p><strong>What to do:</strong> {f.recommendation}</p>
            {f.objects.length > 0 && (
              <div className="table-wrap">
                <table aria-label={f.title}>
                  <thead><tr><th>Name</th><th>Detail</th><th>Location</th></tr></thead>
                  <tbody>
                    {shown.map((o, i) => (
                      <tr key={`${o.dn ?? o.name}-${i}`}><td>{o.name}</td><td>{o.info ?? ""}</td><td className="mono small">{o.dn ?? ""}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {f.objects.length > shown.length && (
              <button className="ghost small" onClick={() => setMore((m) => ({ ...m, [f.check_id]: true }))}>
                Show {f.count > f.objects.length ? `the first ${f.objects.length}` : `all ${f.objects.length}`}
              </button>
            )}
            {f.count > f.objects.length && (
              <p className="muted small">{f.count.toLocaleString("en-US")} affected in total; the first {f.objects.length.toLocaleString("en-US")} are listed.</p>
            )}
          </details>
        );
      })}
    </div>
  );
}

export function useAdSummary() {
  const [data, setData] = useState<AdSummary | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      setData(await api<AdSummary>("/ad/summary"));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  useEffect(() => void load(), [load]);
  // While a run is queued or in progress, check again every 10 seconds.
  useEffect(() => {
    if (!data?.active) return;
    const t = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(t);
  }, [data?.active, load]);
  return { data, error, setError, load };
}

export function AdStatusLine({ data, onRun }: { data: AdSummary; onRun?: () => void }) {
  const { me } = useAuth();
  const runnable = can(me, "assessments.run") && data.config.enabled && data.config.dcs && data.config.account_set;
  const failed = data.last_run && data.last_run.status === "failed" && data.last_run.id !== data.latest?.id ? data.last_run : null;
  return (
    <>
      <div className="row-between">
        <p className="muted" role="status">
          {data.latest
            ? <>Domain <strong>{data.latest.domain}</strong>, assessed {ago(data.latest.finished_at ?? data.latest.requested_at)} through {data.latest.dc} ({fmtDateTime(data.latest.finished_at ?? data.latest.requested_at)}). Runs every {data.config.interval_hours} hours.</>
            : "No assessment has completed yet."}
          {data.active && <> <span className="chip warn">{data.active.status === "running" ? "Assessment running…" : "Assessment queued…"}</span></>}
        </p>
        {onRun && runnable && <button disabled={!!data.active} onClick={onRun}>Run assessment now</button>}
      </div>
      {data.config.dcs && !data.config.encrypted && (
        <p className="error small" role="note"><span className="pill bad">Not encrypted</span> Plain LDAP (proof of concept): directory data
          crosses the network unencrypted. Switch the connection to ldaps on the Integrations page once the domain controllers have a certificate.</p>
      )}
      {failed && <p className="error small" role="alert">The last run failed ({fmtDateTime(failed.finished_at ?? failed.requested_at)}): {failed.error}</p>}
    </>
  );
}

function NotSetUp({ data }: { data: AdSummary }) {
  const { me } = useAuth();
  if (data.config.dcs && data.config.account_set && data.config.enabled) return null;
  return (
    <div className="card notice">
      <h2>Connect Active Directory</h2>
      <p>
        {!data.config.enabled && data.config.dcs ? "Active Directory is switched off on the Integrations page. " : ""}
        Enter the domain controller addresses, the domain name and a read-only service account on the Integrations
        page, test the connection and trust the domain controllers' certificates. The first assessment then runs within a minute.
      </p>
      {can(me, "connectors.manage")
        ? <Link to="/integrations">Open Integrations</Link>
        : <p className="muted small">An administrator with access to Integrations sets this up.</p>}
    </div>
  );
}

export function ActiveDirectory() {
  const { data, error, setError, load } = useAdSummary();
  const [cat, setCat] = useState("all");

  const run = async () => {
    try {
      await api("/ad/assessments", { method: "POST" });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const latest = data?.latest;
  const findings = (data?.findings ?? []).filter((f) => cat === "all" || f.category === cat);
  const c = latest?.counts ?? {};
  return (
    <>
      <h1>Active Directory</h1>
      <p className="muted">
        A read-only assessment of the domain: privileged accounts, Kerberos, delegation, passwords and account hygiene.
        Nothing is changed in the directory, and no password hashes or LAPS passwords are read.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && <NotSetUp data={data} />}
      {data && <AdStatusLine data={data} onRun={() => void run()} />}
      {latest && (
        <div className="kpis">
          <div className="kpi"><span className="kpi-label">Security score</span>
            <span className={`kpi-value score-${scoreClass(latest.score)}`}>{latest.score ?? "-"}<small className="muted">/100</small></span>
            <span className="kpi-sub">100 = no findings</span></div>
          <div className="kpi"><span className="kpi-label">Critical findings</span><span className="kpi-value">{c.critical ?? 0}</span></div>
          <div className="kpi"><span className="kpi-label">High findings</span><span className="kpi-value">{c.high ?? 0}</span></div>
          <div className="kpi"><span className="kpi-label">Medium findings</span><span className="kpi-value">{c.medium ?? 0}</span></div>
          <div className="kpi"><span className="kpi-label">Enabled users</span><span className="kpi-value">{c.enabled_users ?? 0}</span>
            <span className="kpi-sub">{c.users ?? 0} accounts in total</span></div>
          <div className="kpi"><span className="kpi-label">Computers</span><span className="kpi-value">{c.computers ?? 0}</span></div>
          <div className="kpi"><span className="kpi-label">Privileged accounts</span><span className="kpi-value">{c.privileged ?? 0}</span>
            <span className="kpi-sub">members of administrator groups</span></div>
        </div>
      )}
      {latest && (
        <>
          <div className="row-between">
            <h2>Findings</h2>
            <label className="small">Area
              <select value={cat} onChange={(e) => setCat(e.target.value)}>
                <option value="all">All areas</option>
                {Object.entries(CATEGORIES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </label>
          </div>
          <FindingList findings={findings} empty="No findings in this area." />
        </>
      )}
      {data && data.history.length > 0 && (
        <>
          <h2>Assessment history</h2>
          <div className="table-wrap">
            <table aria-label="Assessment history">
              <thead><tr><th>Started</th><th>Result</th><th>Score</th><th>Critical / high</th><th>By</th></tr></thead>
              <tbody>
                {data.history.map((a) => (
                  <tr key={a.id}>
                    <td>{fmtDateTime(a.started_at ?? a.requested_at)}</td>
                    <td><span className={`chip ${a.status === "done" ? "good" : a.status === "failed" ? "bad" : "warn"}`}>{a.status}</span>
                      {a.error && <span className="small muted"> {a.error}</span>}</td>
                    <td>{a.score ?? ""}</td>
                    <td>{a.status === "done" ? `${a.counts.critical ?? 0} / ${a.counts.high ?? 0}` : ""}</td>
                    <td>{a.trigger === "schedule" ? "schedule" : a.requested_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

const PASSWORD_CHECKS = new Set(["asrep_roastable", "kerberoastable", "privileged_kerberoastable", "krbtgt_password_age",
  "privileged_password_never_expires", "builtin_admin_password"]);

export function PasswordAudit() {
  const { data, error, setError, load } = useAdSummary();
  const run = async () => {
    try {
      await api("/ad/assessments", { method: "POST" });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const findings = (data?.findings ?? []).filter((f) => f.category === "password" || PASSWORD_CHECKS.has(f.check_id));
  return (
    <>
      <h1>Password audit</h1>
      <p className="muted">
        Password policy and password settings of accounts, from the read-only Active Directory assessment: empty or
        reversible passwords, passwords that never expire or are years old, and accounts whose password can be attacked
        offline (Kerberoasting, AS-REP roasting).
      </p>
      <p className="small muted">
        Checking for weak, reused or breached passwords needs the password hashes, which this assessment deliberately
        never reads (that would need domain replication rights).
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && <NotSetUp data={data} />}
      {data && <AdStatusLine data={data} onRun={() => void run()} />}
      {data?.latest && <FindingList findings={findings} empty="No password findings in the latest assessment." />}
    </>
  );
}
