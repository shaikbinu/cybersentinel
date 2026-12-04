import { useCallback, useEffect, useState } from "react";
import { api, type AuditRow } from "../../api";
import { fmtDateTime } from "../../time";

interface Page { items: AuditRow[]; next_cursor: string | null }

export function Audit() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [chain, setChain] = useState<{ ok: boolean; checked: number; first_bad_id: number | null } | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async (more: string | null) => {
    const q = new URLSearchParams({ limit: "50" });
    if (more) q.set("cursor", more);
    if (action) q.set("action", action);
    if (outcome) q.set("outcome", outcome);
    try {
      const page = await api<Page>(`/admin/audit?${q}`);
      setRows((prev) => (more ? [...prev, ...page.items] : page.items));
      setCursor(page.next_cursor);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [action, outcome]);
  useEffect(() => void load(null), [load]);

  return (
    <>
      <div className="row-between">
        <h1>Audit log</h1>
        <button className="ghost" onClick={() => api<typeof chain>("/admin/audit/verify").then(setChain).catch((e: Error) => setError(e.message))}>
          Verify integrity
        </button>
      </div>
      {chain && (
        <p className={chain.ok ? "ok" : "error"} role="status">
          {chain.ok ? `Hash chain intact: ${chain.checked} entries verified.` : `Hash chain broken at entry ${chain.first_bad_id}. Escalate immediately.`}
        </p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      <div className="row filters">
        <label>Action starts with<input value={action} onChange={(e) => setAction(e.target.value)} placeholder="auth." /></label>
        <label>Outcome
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="">Any</option><option value="success">Success</option><option value="failure">Failure</option><option value="denied">Denied</option>
          </select>
        </label>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Object</th><th>IP</th><th>Details</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{fmtDateTime(r.ts)}</td>
                <td>{r.actor ?? "system"}</td>
                <td><code>{r.action}</code></td>
                <td><span className={`chip ${r.outcome === "success" ? "good" : r.outcome === "denied" ? "bad" : "warn"}`}>{r.outcome}</span></td>
                <td className="small">{r.object_type ? `${r.object_type} ${String(r.details.username ?? r.object_id ?? "")}` : ""}</td>
                <td className="small">{r.ip ?? ""}</td>
                <td className="small mono">{JSON.stringify(r.details)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {cursor && <button className="ghost" onClick={() => void load(cursor)}>Load more</button>}
    </>
  );
}
