import { useCallback, useEffect, useState } from "react";
import { api, type CollectorStatus, type EvidenceFact, type EvidencePackData, type EvidenceWeight, type ProcessNode } from "../api";
import { can, useAuth } from "../auth";
import { fmtDateTime } from "../time";

// The evidence pack of one incident (backend evidence.py): its own alerts and the Wazuh events around them as one
// list of dated facts, what each collector reported, and which program started which. Read-only: "Collect again"
// only asks the Wazuh connector to read once more.

const STATUS: Record<CollectorStatus, { label: string; cls: string }> = {
  collected: { label: "Collected", cls: "good" }, nothing: { label: "Nothing found", cls: "muted" },
  not_connected: { label: "Not connected", cls: "muted" }, failed: { label: "Failed", cls: "bad" },
  pending: { label: "Queued", cls: "warn" }, idle: { label: "Not collected", cls: "muted" },
};
const WEIGHT: Record<EvidenceWeight, { label: string; cls: string }> = {
  for: { label: "Points to an attack", cls: "bad" }, against: { label: "Points away", cls: "good" },
  neutral: { label: "Note", cls: "muted" },
};
const KIND: Record<string, string> = {
  process: "Program", file: "File", registry: "Registry", logon: "Logon", network: "Network", account: "Account",
  other: "Other",
};
const WAZUH = "wazuh_events";

function Tree({ nodes }: { nodes: ProcessNode[] }) {
  return (
    <ul>
      {nodes.map((n, i) => (
        <li key={i} className={n.in_incident ? "in-incident" : undefined}>
          <strong className="mono">{n.name}</strong>
          {n.weight === "for" && <span className="pill bad">Points to an attack</span>}
          {n.in_incident && <small className="muted"> · in this incident</small>}
          <span className="muted small">
            {n.ts ? ` · ${fmtDateTime(n.ts)}` : " · no start event of its own in the pack"}
            {n.host ? ` · ${n.host}` : ""}{n.user ? ` · ${n.user}` : ""}
          </span>
          {n.command && <div className="mono small command">{n.command}</div>}
          {n.children.length > 0 && <Tree nodes={n.children} />}
        </li>
      ))}
    </ul>
  );
}

function Fact({ f }: { f: EvidenceFact }) {
  const more = f.fields.length > 0 || f.checks.length > 0 || !!f.message;
  const what = <>{f.text}{f.in_incident ? <small className="muted"> · in this incident</small> : null}</>;
  return (
    <tr className={f.in_incident ? "in-incident" : undefined}>
      <td>{fmtDateTime(f.ts)}</td>
      <td>{f.source ?? f.collector}</td>
      <td>{KIND[f.kind] ?? f.kind}</td>
      <td className="mono small">{f.host ?? ""}</td>
      <td>
        {!more ? what : (
          <details>
            <summary>{what}</summary>
            {f.checks.length > 0 && <ul className="small">{f.checks.map((c, n) => <li key={n}>{WEIGHT[c.weight].label}: {c.text}</li>)}</ul>}
            {f.fields.length > 0 && (
              <dl className="facts small">
                {f.fields.map((x, n) => (<div key={n} className="fact-row"><dt>{x.label}</dt><dd className="mono">{x.value}</dd></div>))}
              </dl>
            )}
            {f.message && <div className="mono small command">{f.message}</div>}
            <div className="muted small">Record: {f.ref}{f.level != null ? ` · level ${f.level}` : ""}{f.rule_id ? ` · rule ${f.rule_id}` : ""}</div>
          </details>
        )}
      </td>
      <td><span className={`pill ${WEIGHT[f.weight].cls}`}>{WEIGHT[f.weight].label}</span></td>
    </tr>
  );
}

export function EvidencePack({ id }: { id: number }) {
  const { me } = useAuth();
  const [pack, setPack] = useState<EvidencePackData | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setPack(await api<EvidencePackData>(`/incidents/${id}/evidence`)); } catch { /* shown only when there is a pack */ }
  }, [id]);
  useEffect(() => void load(), [load]);
  const wazuh = pack?.collectors.find((c) => c.key === WAZUH);
  const pending = wazuh?.status === "pending";
  useEffect(() => {
    if (!pending) return;
    const t = window.setInterval(() => void load(), 20000);
    return () => window.clearInterval(t);
  }, [pending, load]);
  if (!pack) return null;

  const collect = async () => {
    setBusy(true);
    setError("");
    try {
      setPack(await api<EvidencePackData>(`/incidents/${id}/evidence/collect`, { method: "POST" }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const w = pack.weights;
  return (
    <section className="investigation evidence-pack" aria-label="Evidence pack">
      <div className="row-between">
        <h3>Evidence pack <span className="muted small">dated facts from every collector, read-only</span></h3>
        {can(me, "incidents.write") && wazuh && wazuh.status !== "not_connected" && (
          <button className="ghost" disabled={busy || pending} onClick={() => void collect()}>
            {pending ? "Queued…" : wazuh.status === "idle" ? "Collect from Wazuh" : "Collect again"}
          </button>
        )}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      <ul className="checklist" aria-label="Evidence collectors">
        {pack.collectors.map((c) => (
          <li key={c.key}>
            <span className={`pill ${STATUS[c.status].cls}`}>{STATUS[c.status].label}</span> <strong>{c.name}</strong>
            <span className="muted small">
              {c.status === "collected" ? ` · ${c.facts.toLocaleString()} fact${c.facts === 1 ? "" : "s"}` : ""}
              {c.at ? ` · ${fmtDateTime(c.at)}` : ""}
              {c.window_start && c.window_end ? ` · window ${fmtDateTime(c.window_start)} to ${fmtDateTime(c.window_end)}` : ""}
            </span>
            {c.note && <div className="small">{c.note}</div>}
          </li>
        ))}
      </ul>
      <p className="muted small">
        {pack.facts.length.toLocaleString()} fact{pack.facts.length === 1 ? "" : "s"} · {w.for} point to an attack · {w.against} point away · {w.neutral} neutral
      </p>

      {pack.enrichment && pack.enrichment.length > 0 && (
        <>
          <h4>What is known about what is involved <span className="muted small">read from what Cyber Sentinel already holds</span></h4>
          <div role="group" aria-label="Enrichment">
            {pack.enrichment.map((p) => (
              <div key={p.key} className="enrichment-part">
                <div>
                  <span className={`pill ${STATUS[p.status].cls}`}>{STATUS[p.status].label}</span> <strong>{p.name}</strong>
                </div>
                {p.note && <div className="small muted">{p.note}</div>}
                {p.items.length > 0 && (
                  <ul className="small">
                    {p.items.map((i, n) => (
                      <li key={`${i.ref ?? i.subject}-${n}`}>
                        <span className="mono">{i.subject}</span>: {i.text}
                        {i.weight !== "neutral" && <> <span className={`pill ${WEIGHT[i.weight].cls}`}>{WEIGHT[i.weight].label}</span></>}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </>
      )}

      {pack.process_tree.length > 0 && (
        <>
          <h4>Which program started which</h4>
          <div className="process-tree" role="group" aria-label="Process tree"><Tree nodes={pack.process_tree} /></div>
        </>
      )}

      {pack.facts.length > 0 && (
        <details open={pack.facts.length <= 12}>
          <summary><strong>Evidence timeline</strong> <span className="muted small">(oldest first)</span></summary>
          <div className="table-wrap">
            <table className="compact" aria-label="Evidence timeline">
              <thead><tr><th>Time</th><th>Source</th><th>Kind</th><th>Computer</th><th>What happened</th><th>Weight</th></tr></thead>
              <tbody>{pack.facts.map((f, n) => <Fact key={`${f.ref}-${n}`} f={f} />)}</tbody>
            </table>
          </div>
        </details>
      )}
    </section>
  );
}
