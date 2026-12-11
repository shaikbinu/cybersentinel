import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type AgentHealthIssue, type Noise, type Suppression } from "../api";
import { can, useAuth } from "../auth";
import { ago, fmtDateTime } from "../time";

// Alert noise control. Suppressed alerts are still stored and counted; they are only hidden from the SOC
// stream and from incident creation. Every change to the list is recorded in the audit log.

const SOURCES: Record<string, string> = { wazuh: "Wazuh", fortigate: "FortiGate", clear_ndr: "Clear NDR", sentinelone: "SentinelOne", m365: "Microsoft 365" };
const CATEGORY: Record<string, string> = { noise: "Noise", agent_health: "Host and agent health", operational: "Operational event" };

function IssueTable({ label, rows }: { label: string; rows: AgentHealthIssue[] }) {
  if (rows.length === 0) return <p className="muted">Nothing in the window.</p>;
  return (
    <div className="table-wrap">
      <table aria-label={label}>
        <thead><tr><th>Endpoint</th><th>Rule</th><th>Event</th><th>Count</th><th>Last seen</th></tr></thead>
        <tbody>
          {rows.map((h) => (
            <tr key={`${h.agent}-${h.rule_id}`}>
              <td>{h.agent ?? ""}</td><td className="mono">{h.rule_id}</td><td>{h.description ?? ""}</td>
              <td>{h.count}</td><td title={fmtDateTime(h.last)}>{ago(h.last)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function matchText(s: Suppression): string {
  const parts = [];
  if (s.rule_id) parts.push(`rule ${s.rule_id}`);
  if (s.agent_name) parts.push(`agent ${s.agent_name}`);
  if (s.rule_group) parts.push(`group ${s.rule_group}`);
  return parts.join(" + ");
}

interface NoiseProposal {
  id: number; created_at: string; source: string; rule_id: string; agent_name: string | null; description: string | null; level: number | null;
  count_24h: number; agents: number; category: string; reason: string; status: "pending" | "accepted" | "rejected" | "kept";
  model: string | null; decided_by: string | null; decided_at: string | null;
}

// The local AI reviews the noisiest rules (never protected ones, never rules behind an incident) and proposes
// hiding routine ones. Nothing is hidden until someone with rule-tuning rights accepts.
function AiNoiseProposals({ manage, onChange }: { manage: boolean; onChange: () => void }) {
  const [d, setD] = useState<{ pending: NoiseProposal[]; recent: NoiseProposal[] } | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(() => { api<{ pending: NoiseProposal[]; recent: NoiseProposal[] }>("/alerts/noise/proposals").then(setD).catch(() => setD(null)); }, []);
  useEffect(() => load(), [load]);
  if (!d) return null;
  const decide = async (p: NoiseProposal, what: "accept" | "reject") => {
    setError("");
    try {
      await api(`/alerts/noise/proposals/${p.id}/${what}`, { method: "POST" });
      load();
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const scope = (p: NoiseProposal) => `rule ${p.rule_id}${p.agent_name ? ` on ${p.agent_name}` : " on every host"}`;
  return (
    <section aria-label="AI noise proposals">
      <h2>AI suggestions <span className="ai-badge">Local AI · you decide</span></h2>
      <p className="muted small">The local AI reviews the noisiest detection rules once they pass 100 alerts a day. Rules tagged with ATT&amp;CK, in a protected group, at incident level, or behind an incident in the last 30 days are never proposed. Accepting adds a normal suppression in your name.</p>
      {error && <p role="alert" className="error">{error}</p>}
      {d.pending.length === 0 ? <p className="muted">No suggestions waiting.</p> : (
        <div className="table-wrap">
          <table aria-label="AI noise suggestions">
            <thead><tr><th>Suppress</th><th>Description</th><th>Alerts (24 h)</th><th>As</th><th>Why</th>{manage && <th />}</tr></thead>
            <tbody>
              {d.pending.map((p) => (
                <tr key={p.id}>
                  <td className="mono small">{SOURCES[p.source] ?? p.source} {scope(p)}</td>
                  <td>{p.description ?? ""}</td><td>{p.count_24h} on {p.agents} host(s)</td>
                  <td>{CATEGORY[p.category] ?? p.category}</td><td className="small">{p.reason}</td>
                  {manage && <td className="row">
                    <button className="small" onClick={() => void decide(p, "accept")}>Accept</button>
                    <button className="ghost small" onClick={() => void decide(p, "reject")}>Reject</button>
                  </td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {d.recent.length > 0 && (
        <details>
          <summary className="small">Recent AI reviews ({d.recent.length})</summary>
          <ul className="small">
            {d.recent.map((p) => (
              <li key={p.id}>{scope(p)}: {p.status === "kept" ? "the AI said to keep showing it" : `${p.status} by ${p.decided_by ?? ""}`}{p.decided_at ? ` ${ago(p.decided_at)}` : ` ${ago(p.created_at)}`}. {p.reason}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

export function AlertNoise() {
  const { me } = useAuth();
  const manage = can(me, "detections.manage");
  const [hours, setHours] = useState(24);
  const [noise, setNoise] = useState<Noise | null>(null);
  const [list, setList] = useState<Suppression[]>([]);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ source: "wazuh", rule_id: "", agent_name: "", rule_group: "", reason: "", category: "noise" });

  const load = useCallback(async () => {
    try {
      const [n, l] = await Promise.all([api<Noise>(`/alerts/noise?hours=${hours}`), api<Suppression[]>("/alerts/suppressions")]);
      setNoise(n);
      setList(l);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [hours]);
  useEffect(() => void load(), [load]);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, string> = { source: form.source, reason: form.reason, category: form.category };
    for (const k of ["rule_id", "agent_name", "rule_group"] as const) if (form[k].trim()) body[k] = form[k].trim();
    try {
      await api("/alerts/suppressions", { method: "POST", body });
      setForm({ source: "wazuh", rule_id: "", agent_name: "", rule_group: "", reason: "", category: "noise" });
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const remove = async (s: Suppression) => {
    if (!window.confirm(`Stop suppressing ${matchText(s)}? Matching alerts will show in the SOC stream again.`)) return;
    try {
      await api(`/alerts/suppressions/${s.id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const prefill = (rule_id: string, agent_name = "", source = "wazuh") => setForm((f) => ({ ...f, rule_id, agent_name, source }));

  return (
    <>
      <div className="row-between">
        <h1>Alert noise</h1>
        <label className="small">Window
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>24 hours</option><option value={72}>3 days</option><option value={168}>7 days</option>
          </select>
        </label>
      </div>
      <p className="muted">
        Suppressed alerts are kept and counted but hidden from the SOC stream and from incident creation.
        Host health and routine operational errors are listed separately below.
      </p>
      {noise?.protected_groups && (
        <p className="small">
          <strong>Never suppressed:</strong> alerts tagged with a MITRE ATT&amp;CK technique, and alerts in these rule
          groups: <span className="mono">{noise.protected_groups.join(", ")}</span>.
        </p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {noise && (
        <p role="status">
          {noise.total} alerts in the window, <strong>{noise.suppressed} suppressed</strong>, {noise.total - noise.suppressed} shown.
        </p>
      )}

      <AiNoiseProposals manage={manage} onChange={() => void load()} />

      <h2>Top rules</h2>
      <div className="table-wrap">
        <table aria-label="Top rules">
          <thead><tr><th>Source</th><th>Rule</th><th>Level</th><th>Description</th><th>Alerts</th><th>Agents</th><th>State</th>{manage && <th />}</tr></thead>
          <tbody>
            {noise?.top_rules.map((r) => (
              <tr key={`${r.source}-${r.rule_id}-${r.suppressed}`}>
                <td>{SOURCES[r.source ?? "wazuh"] ?? r.source}</td>
                <td className="mono">{r.rule_id}</td>
                <td>{r.level}</td>
                <td>{r.description ?? ""}</td>
                <td>{r.count}</td>
                <td>{r.agents}</td>
                <td><span className={`chip ${r.suppressed ? "idle" : "good"}`}>{r.suppressed ? "suppressed" : "shown"}</span></td>
                {manage && <td>{!r.suppressed && <button className="ghost small" onClick={() => prefill(r.rule_id, "", r.source ?? "wazuh")}>Suppress…</button>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>Top agents</h2>
      <div className="table-wrap">
        <table aria-label="Top agents">
          <thead><tr><th>Agent</th><th>Alerts</th><th>Suppressed</th><th>Distinct rules</th></tr></thead>
          <tbody>
            {noise?.top_agents.map((a) => (
              <tr key={a.agent}><td>{a.agent}</td><td>{a.count}</td><td>{a.suppressed}</td><td>{a.rules}</td></tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>Host and agent health</h2>
      <p className="muted small">Needs an administrator (agent queue, memory), but is not a security event.</p>
      {noise && <IssueTable label="Agent health" rows={noise.agent_health} />}

      <h2>Operational events</h2>
      <p className="muted small">Routine system and application errors, kept here at low priority.</p>
      {noise && <IssueTable label="Operational events" rows={noise.operational ?? []} />}

      <h2>Suppression list</h2>
      <div className="table-wrap">
        <table aria-label="Suppression list">
          <thead><tr><th>Matches</th><th>Category</th><th>Reason</th><th>Matched (24 h)</th><th>Added by</th>{manage && <th />}</tr></thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.id}>
                <td>{matchText(s)}</td>
                <td>{CATEGORY[s.category] ?? s.category}</td>
                <td>{s.reason}</td>
                <td>{s.matched_24h}</td>
                <td className="small">{s.created_by} · {fmtDateTime(s.created_at)}</td>
                {manage && <td><button className="ghost small" onClick={() => void remove(s)}>Remove</button></td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {manage && (
        <form className="row filters" onSubmit={(e) => void add(e)} aria-label="Add suppression">
          <label>Source
            <select value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })}>
              {Object.entries(SOURCES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </label>
          <label>Rule id<input value={form.rule_id} onChange={(e) => setForm({ ...form, rule_id: e.target.value })} placeholder="61110" /></label>
          <label>Agent<input value={form.agent_name} onChange={(e) => setForm({ ...form, agent_name: e.target.value })} placeholder="any" /></label>
          <label>Rule group<input value={form.rule_group} onChange={(e) => setForm({ ...form, rule_group: e.target.value })} placeholder="any" /></label>
          <label>Category
            <select value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })}>
              <option value="noise">Noise</option><option value="operational">Operational event</option><option value="agent_health">Host and agent health</option>
            </select>
          </label>
          <label>Reason<input required minLength={5} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="Why this is not actionable" /></label>
          <button type="submit">Suppress</button>
        </form>
      )}
    </>
  );
}
