import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Email Security: SPF, DKIM, DMARC, MX and MTA-STS of our own mail domains, read from public DNS once a day by the
// "Email domain security (DNS)" integration. Read-only: the page says what to fix, nothing is changed.

type State = "good" | "warn" | "bad" | "info";
interface Check { state: State; summary: string; fix: string; record?: string | null; selectors?: string[]; hosts?: string[]; service?: string | null; policy?: string | null }
interface DomainResult { domain: string; grade: string | null; error?: string; checks: Partial<Record<"mx" | "spf" | "dmarc" | "dkim" | "extras", Check>> }
interface Summary {
  configured: boolean;
  integrations: { name: string; enabled: boolean; last_success: string | null; last_error: string | null; checked_at: string | null; domains: DomainResult[] }[];
}

const CHECKS: { key: keyof DomainResult["checks"]; label: string }[] = [
  { key: "spf", label: "SPF" }, { key: "dkim", label: "DKIM" }, { key: "dmarc", label: "DMARC" },
  { key: "mx", label: "MX" }, { key: "extras", label: "MTA-STS / TLS-RPT" },
];
const STATE_TEXT: Record<State, string> = { good: "Good", warn: "Improve", bad: "Fix", info: "Info" };
const STATE_CHIP: Record<State, string> = { good: "good", warn: "warn", bad: "bad", info: "idle" };

function gradeClass(g: string | null) {
  return g === "A" || g === "B" ? "score-good" : g === "C" ? "score-warn" : "score-bad";
}

function DomainCard({ d }: { d: DomainResult }) {
  if (d.error) {
    return (
      <section className="card">
        <h2 className="section-title">{d.domain}</h2>
        <p role="alert" className="error">Could not check: {d.error}</p>
      </section>
    );
  }
  return (
    <section className="card" aria-label={`Mail security of ${d.domain}`}>
      <div className="row-between">
        <h2 style={{ margin: 0 }}>{d.domain}</h2>
        <span className={`email-grade ${gradeClass(d.grade)}`} title="A is best, F needs work now">Grade {d.grade ?? "—"}</span>
      </div>
      <div className="table-wrap">
        <table aria-label={`Checks for ${d.domain}`}>
          <thead><tr><th>Check</th><th>Result</th><th>What it means</th><th>What to do</th></tr></thead>
          <tbody>
            {CHECKS.map(({ key, label }) => {
              const c = d.checks[key];
              if (!c) return null;
              return (
                <tr key={key}>
                  <td><strong>{label}</strong></td>
                  <td><span className={`chip ${STATE_CHIP[c.state]}`}>{STATE_TEXT[c.state]}</span></td>
                  <td>
                    {c.summary}
                    {c.record && <div className="mono small muted" style={{ overflowWrap: "anywhere" }}>{c.record}</div>}
                  </td>
                  <td className="small">{c.fix || <span className="muted">Nothing</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function EmailSecurity() {
  const { me } = useAuth();
  const [d, setD] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<Summary>("/email/summary").then(setD).catch((x: Error) => setError(x.message)); }, []);
  const all = d?.integrations.flatMap((i) => i.domains) ?? [];
  const graded = all.filter((x) => x.grade);
  const count = (k: keyof DomainResult["checks"], s: State) => graded.filter((x) => x.checks[k]?.state === s).length;
  const last = d?.integrations.find((i) => i.last_error);
  const checkedAt = d?.integrations.map((i) => i.checked_at).filter(Boolean).sort().pop() ?? null;
  return (
    <>
      <h1>Email Security</h1>
      <p className="muted small">
        Read-only: the public mail records of your own domains (SPF, DKIM, DMARC, MX, MTA-STS), checked once a day through DNS.
        Weak records let attackers send mail that looks like it comes from you.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {d && !d.configured && (
        <div className="card empty">
          <p>Not set up yet. Add <strong>Email domain security (DNS)</strong> on the Integrations page and approve its
            internet access (cloudflare-dns.com). Without a domain list it checks your Microsoft 365 domains.</p>
          {can(me, "connectors.manage") && <Link className="btn-link" to="/integrations">Integrations</Link>}
        </div>
      )}
      {last?.last_error && <p role="alert" className="error">Last check failed: {last.last_error}</p>}
      {d?.configured && all.length === 0 && !last?.last_error && <p className="muted">Waiting for the first check (it runs within a few minutes once internet access is approved).</p>}
      {checkedAt && <p className="muted small">Checked {ago(checkedAt)} ({fmtDateTime(checkedAt)}).</p>}
      {graded.length > 0 && (
        <div className="kpis" aria-label="Email security summary">
          <div className="kpi"><span className="kpi-label">Domains checked</span><span className="kpi-value">{graded.length}</span>
            <span className="kpi-sub">{graded.filter((x) => x.grade === "A" || x.grade === "B").length} graded A or B</span></div>
          <div className={`kpi${count("dmarc", "good") === graded.length ? " kpi-off" : ""}`}><span className="kpi-label">DMARC not enforcing</span>
            <span className="kpi-value">{graded.length - count("dmarc", "good")}</span><span className="kpi-sub">policy none, missing or no reports</span></div>
          <div className={`kpi${count("spf", "bad") ? "" : " kpi-off"}`}><span className="kpi-label">SPF problems</span>
            <span className="kpi-value">{count("spf", "bad")}</span><span className="kpi-sub">{count("spf", "warn")} soft fail (~all)</span></div>
          <div className={`kpi${count("dkim", "good") === graded.length ? " kpi-off" : ""}`}><span className="kpi-label">DKIM not found</span>
            <span className="kpi-value">{graded.length - count("dkim", "good")}</span><span className="kpi-sub">at the usual selectors</span></div>
        </div>
      )}
      {all.map((x) => <DomainCard key={x.domain} d={x} />)}
    </>
  );
}
