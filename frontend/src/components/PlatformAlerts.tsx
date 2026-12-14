import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api, type PlatformStatus, type VaultState } from "../api";
import { ago } from "../time";

// The platform watching itself (platform_health.py): OpenBao sealed, data sources gone quiet, agents that stopped
// reporting. A blind SOC looks like a quiet day, so these are shown on the Overview and the Platform health page.

const REFRESH_MS = 60_000;

export function usePlatform() {
  const [status, setStatus] = useState<PlatformStatus | null>(null);
  const load = useCallback(() => {
    api<PlatformStatus>("/dashboard/platform").then(setStatus).catch(() => undefined);
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, REFRESH_MS);
    return () => window.clearInterval(t);
  }, [load]);
  return [status, load] as const;
}

export function PlatformProblems({ status }: { status: PlatformStatus }) {
  return (
    <ul className="platform-problems" aria-label="Platform problems">
      {status.problems.map((p) => (
        <li key={p.key} className={`pp-${p.severity}`}>
          <strong>{p.title}</strong>
          {p.since && <span className="muted small"> · last data {ago(p.since)}</span>}
          <div className="muted small">{p.detail}</div>
        </li>
      ))}
    </ul>
  );
}

export function PlatformBanner() {
  const [status] = usePlatform();
  if (!status || status.problems.length === 0) return null;
  const sealed = status.vault.sealed === true;
  return (
    <div className="banner banner-bad" role="alert">
      <div className="banner-text">
        <strong>The platform cannot see everything right now</strong>
        <PlatformProblems status={status} />
      </div>
      {sealed && status.can_unseal
        ? <Link to="/admin/health#unseal" className="btn-link">Unseal OpenBao</Link>
        : <Link to="/admin/health" className="btn-link ghost">Platform health</Link>}
    </div>
  );
}

export function UnsealForm({ vault, onChange }: { vault: VaultState; onChange: () => void }) {
  const [key, setKey] = useState("");
  const [state, setState] = useState<VaultState>(vault);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => setState(vault), [vault]);

  const send = async (body: { key?: string; reset?: boolean }) => {
    setBusy(true);
    setError("");
    try {
      const r = await api<{ vault: VaultState }>("/dashboard/platform/unseal", { method: "POST", body });
      setState(r.vault);
      onChange();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setKey("");          // the share never stays in the page
      setBusy(false);
    }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void send({ key: key.trim() });
  };

  if (state.sealed === false) {
    return <p className="ok">OpenBao is unsealed. Connectors read their credentials again within a minute or two.</p>;
  }
  return (
    <form className="card narrow" id="unseal" onSubmit={submit} aria-label="Unseal OpenBao">
      <h2>Unseal OpenBao</h2>
      <p className="muted small">
        After a restart OpenBao is sealed and no connector can read its credentials. Three of the five key custodians
        each enter their own key share, here or with deploy step 18 (unseal). Shares go straight to OpenBao: they are
        never stored or logged, and only who entered one is recorded in the audit log.
      </p>
      <p><strong>Progress: {state.progress} of {state.threshold || 3} shares</strong></p>
      {error && <p role="alert" className="error">{error}</p>}
      <label>Your unseal key share
        <input type="password" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off"
          spellCheck={false} maxLength={200} />
      </label>
      <div className="row">
        <button type="submit" disabled={busy || key.trim().length < 8}>Submit share</button>
        {state.progress > 0 && (
          <button type="button" className="ghost" disabled={busy} onClick={() => void send({ reset: true })}>
            Start again
          </button>
        )}
      </div>
    </form>
  );
}
