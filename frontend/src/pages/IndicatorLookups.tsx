import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { ago } from "../time";

// Indicator lookups on an incident: public IP addresses and file hashes from its alerts, checked at the services
// switched on under Integrations (VirusTotal, AlienVault OTX, AbuseIPDB, abuse.ch). Only the indicator is sent.

export interface LookupResult {
  id: number; provider: string; provider_label: string; kind: string; value: string;
  status: "pending" | "ok" | "error" | "limited"; verdict: "malicious" | "suspicious" | "clean" | "unknown" | null;
  summary: string | null; link: string | null; requested_at: string; done_at: string | null; trigger: string;
}
interface Service { name: string; label: string; kinds: string[] }
interface Reputation { verdict: "malicious" | "suspicious" | "clean" | "unknown"; malicious: string[]; suspicious: string[]; sources: number; pending: number }
interface Data { services: Service[]; indicators: { kind: string; value: string; results: LookupResult[]; reputation?: Reputation }[] }

function ReputationLine({ r }: { r: Reputation }) {
  if (!r.sources) return null;
  const text = r.verdict === "malicious" ? `Malicious per ${r.malicious.join(", ")} (${r.malicious.length} of ${r.sources} sources)`
    : r.verdict === "suspicious" ? `Suspicious per ${r.suspicious.join(", ")} (${r.sources} sources)`
    : `Not listed as malicious (${r.sources} sources)`;
  return <span className={`pill ${PILL[r.verdict]}`} aria-label="Reputation">Reputation: {text}</span>;
}

const KIND: Record<string, string> = { ip: "IP address", domain: "Domain", sha256: "SHA-256", md5: "MD5" };
const VERDICT: Record<string, string> = { malicious: "Malicious", suspicious: "Suspicious", clean: "Clean", unknown: "No data" };
const PILL: Record<string, string> = { malicious: "bad", suspicious: "warn", clean: "good", unknown: "muted" };

export function ResultChip({ r }: { r: LookupResult }) {
  const state = r.status === "pending" ? "Waiting…" : r.status === "ok" ? VERDICT[r.verdict ?? "unknown"] : r.status === "limited" ? "Limit reached" : "Failed";
  return (
    <li className="lookup-result">
      <span className={`pill ${r.status === "ok" ? PILL[r.verdict ?? "unknown"] : "muted"}`}>{r.provider_label}: {state}</span>
      {r.summary && <span className="small"> {r.summary}</span>}
      {r.link && r.status === "ok" && <> · <a href={r.link} target="_blank" rel="noopener noreferrer" className="small">open</a></>}
      {r.done_at && <span className="muted small"> · {ago(r.done_at)}{r.trigger === "auto" ? " (automatic)" : ""}</span>}
    </li>
  );
}

export function IndicatorLookups({ id }: { id: number }) {
  const { me } = useAuth();
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setData(await api<Data>(`/intel/lookups/incident/${id}`)); } catch (e) { setError((e as Error).message); }
  }, [id]);
  useEffect(() => void load(), [load]);
  const waiting = data?.indicators.some((i) => i.results.some((r) => r.status === "pending"));
  useEffect(() => {
    if (!waiting) return;
    const t = window.setInterval(() => void load(), 3000);
    return () => window.clearInterval(t);
  }, [waiting, load]);

  if (!data || data.indicators.length === 0) return null;
  const names = data.services.map((s) => s.label).join(", ");
  const lookUp = async (value: string) => {
    setError("");
    try { await api("/intel/lookups", { method: "POST", body: { value, incident_id: id } }); await load(); }
    catch (e) { setError((e as Error).message); }
  };
  return (
    <section aria-label="Indicators" className="indicators">
      <h3>Indicators</h3>
      {data.services.length > 0
        ? <p className="muted small">Look up sends only the indicator itself to {names}: never logs, host names or user names.
            When two or more services call an indicator malicious, the incident is raised to at least high. Nothing is
            closed or blocked automatically.</p>
        : <p className="muted small">No lookup service is switched on. An administrator can add VirusTotal, AlienVault OTX, AbuseIPDB or abuse.ch under Integrations.</p>}
      {error && <p role="alert" className="error">{error}</p>}
      <ul className="plain">
        {data.indicators.map((i) => {
          const usable = data.services.some((s) => s.kinds.includes(i.kind));
          return (
            <li key={`${i.kind}:${i.value}`}>
              <span className="muted small">{KIND[i.kind] ?? i.kind}</span> <code>{i.value}</code>{" "}
              {can(me, "incidents.write") && usable && (
                <button className="ghost small" aria-label={`Look up ${i.value}`} onClick={() => void lookUp(i.value)}>Look up</button>
              )}
              {i.reputation && <ReputationLine r={i.reputation} />}
              {i.results.length > 0 && <ul className="plain">{i.results.map((r) => <ResultChip key={r.id} r={r} />)}</ul>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
