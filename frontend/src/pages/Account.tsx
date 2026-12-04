import { useAuth } from "../auth";
import { ROLE_NAMES } from "../nav";
import { ChangePassword } from "./SignIn";
import { useState } from "react";
import { getMotion, setMotion, type Motion } from "../motion";

function MotionSetting() {
  const [m, setM] = useState<Motion>(getMotion());
  return (
    <div className="card narrow">
      <h2 style={{ marginTop: 0 }}>Display</h2>
      <label>
        Animations (live threats ticker, radar)
        <select value={m} onChange={(e) => { const v = e.target.value as Motion; setMotion(v); setM(v); }}>
          <option value="on">On</option>
          <option value="auto">Auto (follow the computer's setting)</option>
          <option value="off">Off</option>
        </select>
      </label>
      <p className="muted small">Saved for you in this browser. Remote desktop sessions often report animations as off, so On is the default.</p>
    </div>
  );
}

export function Account() {
  const { me, refresh } = useAuth();
  if (!me) return null;
  return (
    <>
      <h1>Account</h1>
      <div className="card">
        <dl className="kv">
          <dt>Username</dt><dd>{me.username}</dd>
          <dt>Name</dt><dd>{me.display_name}</dd>
          <dt>Organisation</dt><dd>{me.org === "provider" ? "SOC provider" : "Customer"}</dd>
          <dt>Roles</dt><dd>{me.roles.map((r) => ROLE_NAMES[r] ?? r).join(", ")}</dd>
        </dl>
      </div>
      <MotionSetting />
      <div className="card narrow"><ChangePassword onDone={refresh} /></div>
    </>
  );
}
