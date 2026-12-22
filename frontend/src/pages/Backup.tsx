import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, fmtDateTime } from "../time";

// Backup Security: Veeam Backup & Replication. The Wazuh agent on the backup server reads the "Veeam Backup" event
// log, the Cyber Sentinel rules on the Wazuh server pick out the events, and this page shows them. Nothing is sent
// to the Veeam server for that part. Repository free space and immutability come from the optional Veeam connector.

type Result = "success" | "warning" | "failed";
interface Run {
  name: string; last_run: string; last_result: Result; last_success: string | null; runs: number; failed: number; warnings: number;
}
interface Job extends Run { type: string; overdue: boolean }
interface Event {
  id: number; ts: string; severity: string; kind: string; label: string; class: string;
  server: string | null; user: string | null; subject: string | null; line: string;
}
interface Summary {
  days: number; receiving: boolean; truncated: boolean; servers: { name: string; last: string }[];
  kpis: {
    jobs: number; jobs_failed: number; jobs_warning: number; jobs_overdue: number; machines: number;
    machines_failed: number; tamper: number; malware: number; restores: number;
  };
  last_job: string | null; silent: boolean; silent_hours: number;
  jobs: Job[]; machines: Run[];
  config_backup: { last_run: string; last_result: Result; last_success: string | null } | null;
  restore_tests: { runs: number; failed: number; last_run: string | null; last_result: Result | null };
  tamper: Event[]; changes: Event[]; failures: Event[];
  repositories?: Repositories;
}
// Read by the Veeam connector through the Veeam REST API (read-only account), when it is set up.
interface Repository {
  name: string; type: string; host: string | null; path: string | null; capacity_gb: number | null; free_gb: number | null;
  free_percent: number | null; immutable: boolean | null; immutable_days: number | null; online: boolean | null; member_of: string | null;
}
interface Repositories {
  set_up: boolean; enabled: boolean; last_success: string | null; error: string | null; fresh: boolean;
  server: { name?: string; version?: string } | null; skipped: string[]; rows: Repository[];
}

function size(gb: number | null): string {
  if (gb === null) return "";
  return gb >= 1024 ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;
}

function RepositoriesCard({ rep }: { rep: Repositories }) {
  return (
    <section className="card" aria-label="Repositories">
      <h2>Repositories</h2>
      {!rep.set_up ? (
        <p className="muted small">
          Free space and immutability are not read yet: the event log does not say either. To show them, add
          &quot;Veeam Backup &amp; Replication&quot; under Integrations with a read-only Veeam account (role Veeam Backup Viewer).
        </p>
      ) : (
        <>
          {rep.error && <p className="small error">The last read failed: {rep.error}</p>}
          {!rep.enabled && <p className="small muted">The Veeam integration is switched off; this is the last data read.</p>}
          {rep.rows.length === 0 ? <p className="muted small">{rep.last_success ? "Veeam reported no repository." : "Nothing read yet. Run Test on the Veeam integration."}</p> : (
            <div className="table-wrap"><table className="compact">
              <thead><tr><th>Repository</th><th>Type</th><th>Free</th><th>Capacity</th><th>Immutability</th><th>State</th></tr></thead>
              <tbody>{rep.rows.map((r) => (
                <tr key={`${r.member_of ?? ""}/${r.name}`}>
                  <td>{r.name}{r.member_of && <span className="muted small"> in {r.member_of}</span>}{r.host && <div className="muted small">{r.host}{r.path ? ` ${r.path}` : ""}</div>}</td>
                  <td>{r.type}</td>
                  <td>{r.free_percent === null ? <span className="muted">not reported</span> : (
                    <><span className={`chip ${r.free_percent < 5 ? "bad" : r.free_percent < 10 ? "warn" : "good"}`}>{r.free_percent}%</span> {size(r.free_gb)}</>
                  )}</td>
                  <td>{size(r.capacity_gb)}</td>
                  <td>{r.immutable === null ? <span className="muted">not reported for this type</span>
                    : r.immutable ? <span className="chip good">on{r.immutable_days ? `, ${r.immutable_days} days` : ""}</span>
                      : <span className="chip warn">off</span>}</td>
                  <td>{r.online === false ? <span className="chip bad">offline</span> : r.online ? "online" : ""}</td>
                </tr>
              ))}</tbody></table></div>
          )}
          <p className="small muted">
            {rep.server?.name ? `Backup server ${rep.server.name}${rep.server.version ? `, Veeam ${rep.server.version}` : ""}. ` : ""}
            {rep.last_success ? <>Read {ago(rep.last_success)} through the Veeam REST API, read-only.</> : "Not read yet."}
            {rep.skipped.length > 0 && <> Not read: {rep.skipped.join(", ")}.</>}
            {" "}Tape and other offline copies are not listed here.
          </p>
        </>
      )}
    </section>
  );
}

const CHIP: Record<Result, string> = { success: "good", warning: "warn", failed: "bad" };
const WORD: Record<Result, string> = { success: "Success", warning: "Warning", failed: "Failed" };

function ResultChip({ value }: { value: Result }) {
  return <span className={`chip ${CHIP[value]}`}>{WORD[value]}</span>;
}

function When({ value }: { value: string | null }) {
  return value ? <span title={fmtDateTime(value)}>{ago(value)}</span> : <span className="muted">none in the window</span>;
}

export function Backup() {
  const [days, setDays] = useState(7);
  const [data, setData] = useState<Summary | null>(null);
  const [error, setError] = useState("");
  const [allMachines, setAllMachines] = useState(false);
  useEffect(() => {
    setError("");
    api<Summary>(`/backup/summary?days=${days}`).then(setData).catch((x: Error) => setError(x.message));
  }, [days]);
  const machines = data ? (allMachines ? data.machines : data.machines.filter((m) => m.last_result !== "success")) : [];
  return (
    <>
      <div className="row-between">
        <h1>Backup Security</h1>
        <label className="small">Window{" "}
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Time window">
            <option value={1}>24 hours</option><option value={7}>7 days</option><option value={14}>14 days</option><option value={30}>30 days</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        Veeam Backup &amp; Replication: the last result of every job and machine, jobs that stopped running, and what an attacker does
        before encrypting: restore points, jobs or repositories deleted, protection switched off, and malware found in a backup.
        Read from the backup server&apos;s event log through Wazuh; nothing is sent to the Veeam server.
      </p>
      {error && <p role="alert" className="error">{error}</p>}
      {data && !data.receiving && (
        <section className="card notice" aria-label="Set-up">
          <h2>No Veeam events received yet</h2>
          <p className="small">Two steps, both outside Cyber Sentinel:</p>
          <ol className="small">
            <li>Install the Cyber Sentinel Veeam rules on the Wazuh server.</li>
            <li>Let the Wazuh agent on the Veeam backup server read the &quot;Veeam Backup&quot; event log.</li>
          </ol>
          <p className="small muted">The exact steps are in the runbook <span className="mono">docs/runbooks/backup-veeam.md</span>. Results appear here within two minutes of the next job that finishes.</p>
        </section>
      )}
      {data && data.receiving && (
        <>
          {data.silent && (
            <section className="card notice" aria-label="Silent">
              <h2>No backup job has reported for more than {data.silent_hours} hours</h2>
              <p className="small">The last job result arrived {data.last_job ? ago(data.last_job) : "before this window"}. Either the jobs have stopped (service down, jobs disabled) or the
                Wazuh agent on the Veeam server no longer sends its events. Check both today.</p>
            </section>
          )}
          <div className="kpis" aria-label="Backup summary">
            <div className={`kpi${data.kpis.jobs_failed ? "" : " kpi-off"}`}><span className="kpi-label">Jobs failed</span><span className="kpi-value">{data.kpis.jobs_failed}</span>
              <span className="kpi-sub">of {data.kpis.jobs} job(s), on their last run</span></div>
            <div className={`kpi${data.kpis.jobs_overdue ? "" : " kpi-off"}`}><span className="kpi-label">Jobs stopped running</span><span className="kpi-value">{data.kpis.jobs_overdue}</span>
              <span className="kpi-sub">{data.kpis.jobs_warning} finished with a warning</span></div>
            <div className={`kpi${data.kpis.machines_failed ? "" : " kpi-off"}`}><span className="kpi-label">Machines not backed up</span><span className="kpi-value">{data.kpis.machines_failed}</span>
              <span className="kpi-sub">of {data.kpis.machines} machine(s), on their last run</span></div>
            <div className={`kpi${data.kpis.tamper + data.kpis.malware ? "" : " kpi-off"}`}><span className="kpi-label">Deletions and tampering</span><span className="kpi-value">{data.kpis.tamper + data.kpis.malware}</span>
              <span className="kpi-sub">{data.kpis.malware} malware detection(s)</span></div>
          </div>
          {data.truncated && <p className="small muted">Showing the latest 20,000 events of the window.</p>}

          <section className="card" aria-label="Deletions and tampering">
            <h2>Deletions, tampering and malware</h2>
            {data.tamper.length === 0 ? <p className="muted small">None in this window: no job, restore point or repository was deleted, no protection was switched off and Veeam reported no malware.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>What</th><th>User</th><th>About</th><th>Event</th></tr></thead>
                <tbody>{data.tamper.map((e) => (
                  <tr key={e.id}><td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td>
                    <td><span className={`sev sev-${e.severity}`}>{e.severity}</span> {e.label}</td>
                    <td>{e.user ?? ""}</td><td>{e.subject ?? ""}</td><td className="small">{e.line}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Jobs">
            <h2>Jobs</h2>
            {data.jobs.length === 0 ? <p className="muted small">No job finished in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Job</th><th>Type</th><th>Last result</th><th>Last run</th><th>Last good run</th><th>Runs</th><th>Failed</th></tr></thead>
                <tbody>{data.jobs.map((j) => (
                  <tr key={j.name}><td>{j.name}</td><td>{j.type}</td>
                    <td><ResultChip value={j.last_result} />{j.overdue && <> <span className="chip warn">stopped running</span></>}</td>
                    <td><When value={j.last_run} /></td><td><When value={j.last_success} /></td>
                    <td>{j.runs}</td><td>{j.failed ? <span className="chip bad">{j.failed}</span> : <span className="muted">0</span>}</td></tr>
                ))}</tbody></table></div>
            )}
            <p className="small muted">
              Configuration backup: {data.config_backup ? <>{WORD[data.config_backup.last_result].toLowerCase()}, {ago(data.config_backup.last_run)}</> : "no run in this window"}.
              {" "}Restore tests (SureBackup): {data.restore_tests.runs ? <>{data.restore_tests.runs} run(s), {data.restore_tests.failed} failed, last {data.restore_tests.last_run ? ago(data.restore_tests.last_run) : ""}</> : "none in this window"}.
              {" "}Restores started or finished: {data.kpis.restores}.
            </p>
          </section>

          <section className="card" aria-label="Machines">
            <div className="row-between">
              <h2>Machines{allMachines ? "" : " not backed up on their last run"}</h2>
              <button className="linklike" onClick={() => setAllMachines(!allMachines)}>{allMachines ? "Show problems only" : `Show all ${data.machines.length} machines`}</button>
            </div>
            {machines.length === 0 ? <p className="muted small">{data.machines.length ? "Every machine was backed up on its last run." : "No machine result in this window."}</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>Machine</th><th>Last result</th><th>Last run</th><th>Last good backup</th><th>Runs</th><th>Failed</th></tr></thead>
                <tbody>{machines.map((m) => (
                  <tr key={m.name}><td>{m.name}</td><td><ResultChip value={m.last_result} /></td>
                    <td><When value={m.last_run} /></td><td><When value={m.last_success} /></td>
                    <td>{m.runs}</td><td>{m.failed ? <span className="chip bad">{m.failed}</span> : <span className="muted">0</span>}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Failures">
            <h2>Failed runs</h2>
            {data.failures.length === 0 ? <p className="muted small">None in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>What</th><th>Job or machine</th><th>Event</th></tr></thead>
                <tbody>{data.failures.map((e) => (
                  <tr key={e.id}><td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td><td>{e.label}</td><td>{e.subject ?? ""}</td><td className="small">{e.line}</td></tr>
                ))}</tbody></table></div>
            )}
          </section>

          <section className="card" aria-label="Changes and sign-ins">
            <h2>Changes, sign-in problems and restores</h2>
            {data.changes.length === 0 ? <p className="muted small">None in this window.</p> : (
              <div className="table-wrap"><table className="compact">
                <thead><tr><th>When</th><th>What</th><th>User</th><th>About</th><th>Event</th></tr></thead>
                <tbody>{data.changes.map((e) => (
                  <tr key={e.id}><td title={fmtDateTime(e.ts)}>{ago(e.ts)}</td>
                    <td>{e.class === "access" || e.class === "problem" ? <span className="chip warn">{e.label}</span> : e.label}</td>
                    <td>{e.user ?? ""}</td><td>{e.subject ?? ""}</td><td className="small">{e.line}</td></tr>
                ))}</tbody></table></div>
            )}
            <p className="small muted">Backup server{data.servers.length === 1 ? "" : "s"} reporting: {data.servers.map((s) => s.name).join(", ") || "none in this window"}.</p>
          </section>
        </>
      )}
      {data?.repositories && <RepositoriesCard rep={data.repositories} />}
    </>
  );
}
