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
  server_time: string;
  display_timezone: string;
  // The client this session works for (none: all clients, provider staff only) and the ones it may work for.
  customer?: ClientRef | null;
  customers?: ClientRef[];
}

// A client is an organisation whose estate is monitored; the API calls it a customer.
export interface ClientRef { id: number; name: string }
export interface ClientRow extends ClientRef { slug: string; active: boolean; users: number; created_at: string }

export interface UserRow {
  customer_id?: number | null;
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

export interface Kpi { key: string; label: string; value: number | null; hint?: string | null }
export interface DataSource { key: string; name: string; kind: string; status: "connected" | "degraded" | "not_connected"; detail?: string | null }
export interface Series { key: string; label: string; points: { ts: string; value: number }[] }
export interface GeoPoint {
  lat: number; lon: number; label: string; count?: number;
  code?: string; n3?: string; addresses?: number; by?: Record<string, number>;
}
export interface RecentAlert {
  id: number; ts: string; severity: string; level: number; rule: string; rule_id: string; agent: string | null; mitre: string[];
  count?: number; first_ts?: string;
}
export interface Overview {
  generated_at: string;
  kpis: Kpi[];
  sources: DataSource[];
  incidents_visible: boolean;
  incidents: { id: string; title: string; severity: string; status: string; created_at: string; asset?: string | null; last_seen?: string; alert_count?: number }[];
  severity: Record<string, number> | null;
  alert_trend: Series[] | null;
  top_assets: { name: string; count: number }[];
  recent_alerts?: RecentAlert[];
  suppressed_24h?: number | null;
  threat_origins: GeoPoint[];
  attack_map?: { hours: number; total: number; unknown: number } | null;
  sites: GeoPoint[];
  threat_feed: FeedEntry[];
  console_activity: Series;
  health: Health["components"];
}

export interface FeedEntry {
  id: string;
  title: string;
  source: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  exploited: boolean;
  published_at: string;
  url?: string | null;
}

export interface NoiseRule { source?: string; rule_id: string; description: string | null; level: number; suppressed: boolean; count: number; agents: number }
export interface NoiseAgent { agent: string; count: number; suppressed: number; rules: number }
export interface AgentHealthIssue { agent: string | null; rule_id: string; description: string | null; count: number; last: string }
export interface Noise {
  hours: number; total: number; suppressed: number;
  top_rules: NoiseRule[]; top_agents: NoiseAgent[]; agent_health: AgentHealthIssue[];
  operational?: AgentHealthIssue[]; protected_groups?: string[];
}
export interface Suppression {
  id: number; source: string; rule_id: string | null; agent_name: string | null; rule_group: string | null;
  reason: string; category: "noise" | "agent_health" | "operational"; created_by: string; created_at: string; matched_24h: number;
}

export type IncidentStatus = "new" | "acknowledged" | "investigating" | "resolved" | "false_positive";
export interface Incident {
  id: number; title: string; severity: string; status: IncidentStatus; rule: string; summary: string;
  code?: string | null; subject?: string | null; agent_name: string | null; src_ip: string | null; mitre_ids: string[]; alert_count: number;
  first_seen: string; last_seen: string; assignee: string | null; resolution: string | null;
  created_by: string; created_at: string; updated_at: string; closed_at: string | null;
  disposition?: Decision | null; disposition_by?: string | null;
  verdict?: Verdict | null; verdict_confidence?: number | null; verdict_reason?: string | null; verdict_action?: string | null;
  verdict_evidence?: { source: string; weight: "for" | "against" | "neutral"; text: string }[];
  handled_auto?: boolean; handled_reason?: string | null;
  verdict_score?: number | null; risk?: number | null;
  ai_score?: number | null; ai_agreement?: "agree" | "higher" | "lower" | null; ai_reasons?: string[] | null;
  ai_needs_human?: boolean | null; ai_model?: string | null; ai_at?: string | null;
  ai_proposal?: AiProposal | null; ai_proposal_reason?: string | null; ai_proposal_state?: "pending" | "accepted" | "rejected" | null;
  ai_proposal_by?: string | null; ai_proposal_at?: string | null;
  escalation_level?: number; escalated_at?: string | null; escalation_due_at?: string | null;
  score?: number | null; score_factors?: ScoreFactor[]; lane?: Lane | null; lane_reason?: string | null; score_at?: string | null;
  drop_audit?: "agreed" | "disagreed" | null; drop_audit_by?: string | null; drop_audit_at?: string | null; drop_audit_note?: string | null;
  review?: ReviewAnswer | null; review_lane?: Lane | null; review_agrees?: boolean | null; review_at?: string | null; review_note?: string | null;
  cause?: string | null;
}
// A root cause (backend causes.py): one weakness that explains several open incidents
export interface Issue {
  key: string; title: string; severity: "critical" | "high" | "medium" | "low"; what: string; fix: string[]; incidents: number; risk: number;
  lane: Lane | null; subjects: string[]; first_seen: string; last_seen: string;
}
// The Claude review (backend review.py): a second reading of the evidence pack, next to the score engine. Advisory.
export interface ReviewAnswer {
  verdict: "malicious" | "suspicious" | "benign" | "unclear"; lane: Lane; confidence: "low" | "medium" | "high";
  summary: string; reasons: string[]; disagreement: string; next_steps: string[]; missing: string[];
  model?: string | null; provider?: string; masked?: boolean; fallback?: boolean; engine_lane?: Lane | null; engine_score?: number | null;
}
export interface ReviewState { on: boolean; why: string | null; mask: boolean; cap: number; used: number; eligible?: boolean; running?: boolean }
export interface ReviewFigures extends ReviewState { days: number; reviewed: number; agreed: number; disagreed: number }
// The score engine (backend scoring.py): fixed rules over the evidence pack, one readable line per factor.
export type Lane = "fast" | "alert" | "queue" | "drop";
export interface ScoreFactor { key: string; label: string; points: number; detail: string | null }
export interface LaneSummary {
  lanes: Record<Lane, number>; unscored: number;
  drop_audit: { days: number; dropped: number; agreed: number; disagreed: number; sample: Incident[] };
  review?: ReviewFigures;
}
export interface EscalationPolicy {
  enabled: boolean; critical: number; high: number; medium: number; low: number; updated_at?: string | null; levels?: number;
}
// The analyst's decision when closing an incident.
export type Decision = "true_positive" | "benign" | "false_positive";
// What one alert actually recorded: the event, its facts, why the rule fired, and fixed checks on the facts.
export interface AlertDetail {
  event: string | null; fields: { label: string; value: string }[]; message: string | null; why: string[];
  checks: { weight: "for" | "against" | "neutral"; text: string }[];
}
export type AiProposal = "close_benign" | "close_false_positive" | "escalate";
export type Verdict = "confirmed" | "likely" | "check" | "patch" | "expected" | "false_positive";
// The evidence pack of an incident (backend evidence.py): dated facts from every collector and what each reported.
export type EvidenceWeight = "for" | "against" | "neutral";
export type CollectorStatus = "collected" | "nothing" | "not_connected" | "failed" | "pending" | "idle";
export interface EvidenceCollector {
  key: string; name: string; status: CollectorStatus; note: string | null; facts: number; total: number | null;
  at: string | null; requested_by: string | null; window_start: string | null; window_end: string | null;
}
export interface EvidenceFact {
  ts: string; collector: string; source: string | null; kind: string; host: string | null; text: string;
  weight: EvidenceWeight; ref: string; in_incident: boolean; level: number | null; rule_id: string | null;
  event: string | null; message: string | null; fields: { label: string; value: string }[];
  checks: { weight: EvidenceWeight; text: string }[];
}
export interface ProcessNode {
  name: string; image: string | null; command: string | null; user: string | null; host: string | null;
  ts: string | null; weight: EvidenceWeight; in_incident: boolean; stub: boolean; children: ProcessNode[];
}
export interface EvidencePackData {
  incident_id: number; generated_at: string; collectors: EvidenceCollector[]; facts: EvidenceFact[];
  kinds: Record<string, number>; weights: Record<EvidenceWeight, number>; process_tree: ProcessNode[];
  enrichment?: EnrichmentPart[];
}
export interface EnrichmentPart {
  key: string; name: string; status: CollectorStatus; note: string | null;
  items: { subject: string; text: string; weight: EvidenceWeight; ref: string | null }[];
}

export type CheckStatus = "found" | "clear" | "unknown";
export interface InvestigationGroup {
  source: string; source_label: string; rule_id: string; rule: string; host: string | null; account: string | null;
  count: number; first: string; last: string; level: number; severity: string; in_incident: boolean;
  tactics: string[]; kinds: string[];
}
export interface Investigation {
  incident_id: number; generated_at: string;
  entities: { computers: string[]; internal_addresses: string[]; outside_addresses: string[]; accounts: string[] };
  timeline: { start: string; end: string; total_alerts: number; groups: InvestigationGroup[]; truncated: boolean; by_source: Record<string, number> };
  chains: { id: string; severity: string; name: string; meaning: string; steps: { ts: string; source: string; text: string }[] }[];
  checks: { id: string; question: string; status: CheckStatus; answer: string }[];
  summary: Record<CheckStatus, number>;
}

export interface IncidentDetail {
  incident: Incident;
  review_state?: ReviewState;
  alerts: { id: number; ts: string; severity: string; level: number; rule_id: string; rule: string; agent: string | null;
    src_ip: string | null; mitre: string[]; tactics: string[]; location: string | null; source?: string; detail?: AlertDetail }[];
  earlier?: { id: number; closed_at: string; status: string; decision: Decision | null; by: string | null; reason: string }[];
  decisions?: { key: Decision; label: string; meaning: string }[];
  notes: { id: number; ts: string; author: string; kind: string; text: string }[];
  playbooks?: { id: string; title: string; steps: string[] }[];
  evidence?: SigninEvidence | null;
  about?: { code: string; name: string; about: string; steps: string[] } | null;
  facts?: { first: string | null; last: string | null; hosts: string[]; addresses: string[]; countries: string[]; rules: { rule: string; count: number }[] };
}

export interface VaultState { reachable: boolean; sealed: boolean | null; progress: number; threshold: number; detail: string | null }
export interface PlatformProblem { key: string; severity: "critical" | "high" | "medium"; title: string; detail: string; since: string | null }
export interface PlatformStatus { vault: VaultState; problems: PlatformProblem[]; can_unseal: boolean; checked_at: string }

export interface AiStatus { enabled: boolean; available: boolean; models: string[]; embed_model?: string | null; detail: string | null }

export interface AiRequestRow {
  id: number; created_at: string; finished_at: string | null; username: string; purpose: string;
  object_type: string | null; object_id: string | null; status: "running" | "ok" | "error"; model: string | null;
  response: string | null; error: string | null; prompt_tokens: number | null; completion_tokens: number | null;
  duration_ms: number | null; trigger?: "user" | "auto";
  refs?: { source: string; ref: string; title: string; label: string; score: number; rows?: number }[];
}

export interface SigninEvidence {
  failed_signins: number; successful_signins_flagged: number; accounts: number; addresses: string[]; countries: string[];
  failure_reasons: Record<string, number>; lockouts: number; mfa_results: Record<string, number>;
  rows: { ts: string; account: string | null; src_ip: string | null; country: string | null; outcome: string; mfa: string | null; client: string | null; why_flagged: string | null }[];
}
