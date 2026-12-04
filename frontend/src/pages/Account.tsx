import { useAuth } from "../auth";
import { ROLE_NAMES } from "../nav";
import { ChangePassword } from "./SignIn";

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
      <div className="card narrow"><ChangePassword onDone={refresh} /></div>
    </>
  );
}
