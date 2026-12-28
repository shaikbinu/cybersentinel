// Sign-in flow, driven by the stage the API returns:
// password -> MFA enrolment (first time) or MFA code -> forced password change -> console.
import { useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { api, ApiError, type Stage } from "../api";
import { useAuth } from "../auth";
import { Icon } from "../components/Icon";
import { Brand, Logo } from "../components/Logo";
import type { Icon as IconName } from "../nav";

function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    const problems = e.body.problems;
    return Array.isArray(problems) ? `${e.message}: ${problems.join("; ")}` : e.message;
  }
  return "Cannot reach the server";
}

export function SignIn() {
  const { me, refresh } = useAuth();
  const stage: Stage | "password" = me?.stage ?? "password";
  const at = stage === "password" ? 0 : stage === "password_change" ? 2 : 1;
  return (
    <div className="si">
      <section className="si-hero">
        <Brand />
        <div className="si-scope-wrap" aria-hidden="true">
          <div className="si-scope">
            <svg viewBox="0 0 100 100" className="si-rings">
              <line x1="50" y1="6" x2="50" y2="94" />
              <line x1="6" y1="50" x2="94" y2="50" />
              <circle cx="50" cy="50" r="16" />
              <circle cx="50" cy="50" r="30" />
              <circle cx="50" cy="50" r="44" className="si-ring-out" />
            </svg>
            <div className="si-sweep" />
            <div className="si-core"><Logo size={120} animate /></div>
            {BLIPS.map((b) => (
              <div key={b.label} className="si-blip" style={{ left: `${b.x}%`, top: `${b.y}%` }}><i /><span>{b.label}</span></div>
            ))}
          </div>
        </div>
        <div className="si-copy">
          <h2>One watch over <em>every system.</em></h2>
          <p>
            Alerts, identities, cloud accounts, backups and compliance evidence, read from your own systems and shown
            in one place.
          </p>
          <ul className="si-facts">
            {FACTS.map((f) => <li key={f.text}><Icon name={f.icon} size={16} />{f.text}</li>)}
          </ul>
        </div>
      </section>
      <section className="si-panel">
        <div className="signin-card">
          <ol className="si-steps" aria-label="Sign-in steps">
            {STEPS.map((s, n) => (
              <li key={s} className={n < at ? "done" : undefined} aria-current={n === at ? "step" : undefined}>{s}</li>
            ))}
          </ol>
          {stage === "password" && <PasswordStep onDone={refresh} />}
          {stage === "mfa" && <MfaStep onDone={refresh} />}
          {stage === "mfa_enroll" && <EnrollStep onDone={refresh} />}
          {stage === "password_change" && <ChangePassword onDone={refresh} intro="Choose a new password to finish setting up your account." />}
          <p className="si-help small">Trouble signing in? Contact your administrator.</p>
        </div>
        <p className="small si-legal">
          <span>Authorised users only. Activity is recorded in the audit log.</span>
          <span>© Cyber Sentinel</span>
        </p>
      </section>
    </div>
  );
}

const STEPS = ["Account", "Verification"];

const FACTS: { icon: IconName; text: string }[] = [
  { icon: "check", text: "Read-only on your systems" },
  { icon: "key", text: "Two-factor sign-in for every account" },
  { icon: "log", text: "Every action in the audit log" },
];

// What the watch covers, as contacts on the scope: positions in percent of the scope, on its two outer rings.
const BLIPS: { label: string; x: number; y: number }[] = [
  { label: "Cloud", x: 50, y: 6 },
  { label: "Endpoints", x: 74.6, y: 32.8 },
  { label: "Network", x: 92.5, y: 61.4 },
  { label: "Backups", x: 60.3, y: 78.2 },
  { label: "Compliance", x: 24.8, y: 86 },
  { label: "Email", x: 21, y: 57.8 },
  { label: "Identity", x: 10.1, y: 31.4 },
  { label: "Vulnerabilities", x: 39.7, y: 21.8 },
];

function PasswordStep({ onDone }: { onDone: () => Promise<void> }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/auth/login", { method: "POST", body: { username, password } });
      setPassword("");
      await onDone();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit}>
      <h1>Sign in</h1>
      <p className="si-sub">Use your Cyber Sentinel account to open the console.</p>
      <label>
        Username
        <input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
      </label>
      <div className="si-pass">
        <label>
          Password
          <input type={show ? "text" : "password"} autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} required />
        </label>
        <button type="button" className="si-show" aria-pressed={show} onClick={() => setShow(!show)}>{show ? "Hide" : "Show"}</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      <button type="submit" disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
    </form>
  );
}

function CodeForm({ onDone, label }: { onDone: () => Promise<void>; label: string }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/auth/mfa/verify", { method: "POST", body: { code } });
      await onDone();
    } catch (err) {
      setError(errorText(err));
      if (err instanceof ApiError && err.status === 401) await onDone().catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit}>
      <label>
        {label}
        <input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,8}" value={code}
          onChange={(e) => setCode(e.target.value)} required autoFocus />
      </label>
      {error && <p role="alert" className="error">{error}</p>}
      <button type="submit" disabled={busy}>Verify</button>
    </form>
  );
}

function MfaStep({ onDone }: { onDone: () => Promise<void> }) {
  return (
    <>
      <h1>Two-factor check</h1>
      <p className="muted">Enter the 6-digit code from your authenticator app.</p>
      <CodeForm onDone={onDone} label="Authentication code" />
    </>
  );
}

function EnrollStep({ onDone }: { onDone: () => Promise<void> }) {
  const [secret, setSecret] = useState("");
  const [qr, setQr] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    api<{ secret: string; otpauth_uri: string }>("/auth/mfa/enroll", { method: "POST" })
      .then(async (r) => {
        if (!live) return;
        setSecret(r.secret);
        setQr(await QRCode.toDataURL(r.otpauth_uri, { margin: 1, width: 200 }));
      })
      .catch((e) => live && setError(errorText(e)));
    return () => {
      live = false;
    };
  }, []);
  return (
    <>
      <h1>Set up two-factor sign-in</h1>
      <p className="muted">
        MFA is mandatory. Scan this code with an authenticator app (Microsoft Authenticator, Google Authenticator or
        similar), then enter the 6-digit code it shows.
      </p>
      {qr && <img className="qr" src={qr} alt="MFA QR code" width={200} height={200} />}
      {secret && (
        <p className="small">
          Or enter this key manually: <code className="secret">{secret.replace(/(.{4})/g, "$1 ").trim()}</code>
        </p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      <CodeForm onDone={onDone} label="Code from the app" />
    </>
  );
}

export function ChangePassword({ onDone, intro }: { onDone: () => Promise<void>; intro?: string }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (next !== confirm) {
      setError("The new passwords do not match");
      return;
    }
    try {
      await api("/auth/password", { method: "POST", body: { current_password: current, new_password: next } });
      setCurrent("");
      setNext("");
      setConfirm("");
      setDone(true);
      await onDone();
    } catch (err) {
      setError(errorText(err));
    }
  }
  return (
    <form onSubmit={submit}>
      <h1>Change password</h1>
      {intro && <p className="muted">{intro}</p>}
      <p className="muted small">At least 12 characters, with three of: lower case, upper case, digits, symbols.</p>
      <label>
        Current password
        <input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
      </label>
      <label>
        New password
        <input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required minLength={12} />
      </label>
      <label>
        Confirm new password
        <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
      </label>
      {error && <p role="alert" className="error">{error}</p>}
      {done && <p className="ok">Password changed. Your other sessions were signed out.</p>}
      <button type="submit">Save password</button>
    </form>
  );
}
