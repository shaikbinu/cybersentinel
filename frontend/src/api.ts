// Thin fetch wrapper: same-origin cookies, the CSRF header the API requires on writes,
// and RFC 9457 problem details turned into ApiError.

export class ApiError extends Error {
  status: number;
  body: Record<string, unknown>;
  constructor(status: number, body: Record<string, unknown>) {
    super(typeof body.detail === "string" ? body.detail : `Request failed (${status})`);
    this.status = status;
    this.body = body;
  }
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-CS-Request"] = "1";
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export type Stage = "mfa" | "mfa_enroll" | "password_change" | "active";

export interface Me {
  id: string;
  username: string;
  display_name: string;
  org: "provider" | "customer";
  roles: string[];
  permissions: string[];
  stage: Stage;
}

export interface UserRow {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  org: "provider" | "customer";
  roles: string[];
  disabled: boolean;
  mfa_enrolled: boolean;
  must_change_password: boolean;
  locked: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface RoleRow {
  code: string;
  name: string;
  org: "provider" | "customer";
  description: string;
  permissions: string[];
}

export interface AuditRow {
  id: number;
  ts: string;
  actor: string | null;
  action: string;
  object_type: string | null;
  object_id: string | null;
  outcome: "success" | "failure" | "denied";
  ip: string | null;
  details: Record<string, unknown>;
}

export interface Health {
  status: "ok" | "degraded" | "down";
  version: string;
  components: { name: string; status: "ok" | "degraded" | "down" | "not_installed"; detail?: string | null }[];
}
