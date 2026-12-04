import { useEffect, useState } from "react";
import { api, type Health } from "../api";
import { useAuth } from "../auth";

const STATUS_LABEL = { ok: "Healthy", degraded: "Degraded", down: "Down", not_installed: "Not installed yet" } as const;

export function HealthTiles() {
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<Health>("/dashboard/health").then(setHealth).catch((e: Error) => setError(e.message));
  }, []);
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!health) return <p className="muted">Loading…</p>;
  return (
    <div className="tiles">
      {health.components.map((c) => (
        <div key={c.name} className={`tile status-${c.status}`}>
          <span className="dot" aria-hidden="true" />
          <div>
            <strong>{c.name}</strong>
            <small>{STATUS_LABEL[c.status]}{c.detail ? ` · ${c.detail}` : ""}</small>
          </div>
        </div>
      ))}
    </div>
  );
}

export function Overview() {
  const { me } = useAuth();
  return (
    <>
      <h1>Overview</h1>
      <p className="muted">Welcome, {me?.display_name}. SOC data appears here once the Wazuh connector and event pipeline are live (modules 2 and 3).</p>
      <section>
        <h2>Platform health</h2>
        <HealthTiles />
      </section>
    </>
  );
}

export function PlatformHealth() {
  return (
    <>
      <h1>Platform health</h1>
      <p className="muted">Detailed infrastructure metrics are in the admin ops monitor (Grafana) for administrators.</p>
      <HealthTiles />
    </>
  );
}
