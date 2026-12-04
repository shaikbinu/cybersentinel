// Sign-in flow, driven by the stage the API returns:
// password -> MFA enrolment (first time) or MFA code -> forced password change -> console.
import { useEffect, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { api, ApiError, type Stage } from "../api";
import { useAuth } from "../auth";
import { Brand } from "../components/Logo";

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
  return (
    <div className="signin">
      <div className="card signin-card">
        <Brand />
        {stage === "password" && <PasswordStep onDone={refresh} />}
        {stage === "mfa" && <MfaStep onDone={refresh} />}
        {stage === "mfa_enroll" && <EnrollStep onDone={refresh} />}
        {stage === "password_change" && <ChangePassword onDone={refresh} intro="Choose a new password to finish setting up your account." />}
      </div>
      <p className="muted small">Authorised users only. Activity is recorded in the audit log.</p>
    </div>
  );
}

function PasswordStep({ onDone }: { onDone: () => Promise<void> }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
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
      <label>
        Username
        <input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
      </label>
      <label>
        Password
        <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </label>
      {error && <p role="alert" className="error">{error}</p>}
      <button type="submit" disabled={busy}>Continue</button>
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
