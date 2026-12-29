"""Request and response models. Inputs forbid unknown fields and bound every string."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, model_validator

USERNAME_RE = r"^[a-z0-9][a-z0-9._-]{1,63}$"
Username = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=USERNAME_RE)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Code = Annotated[str, StringConstraints(strip_whitespace=True, min_length=6, max_length=8)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
RoleCode = Annotated[str, StringConstraints(max_length=64)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(In):
    username: Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=64)]
    password: Password


class StageOut(BaseModel):
    stage: str


class MfaVerifyIn(In):
    code: Code


class MfaEnrollOut(BaseModel):
    secret: str
    otpauth_uri: str


class PasswordChangeIn(In):
    current_password: Password
    new_password: Password


class CustomerRef(BaseModel):
    id: int
    name: str


class MeOut(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str
    org: str
    roles: list[str]
    permissions: list[str]
    stage: str
    server_time: datetime
    display_timezone: str
    # The customer this session works for (none: all customers, provider staff only) and the ones it may work for.
    customer: CustomerRef | None = None
    customers: list[CustomerRef] = []


class ScopeIn(In):
    customer_id: int | None = Field(default=None, ge=1)   # empty: all customers


CustomerName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=120)]


class CustomerOut(BaseModel):
    id: int
    slug: str
    name: str
    active: bool
    users: int
    created_at: datetime


class CustomerCreateIn(In):
    name: CustomerName
    # short name used in addresses and file names; cannot be changed later
    slug: Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=r"^[a-z0-9][a-z0-9-]{1,38}$")]


class CustomerPatchIn(In):
    name: CustomerName


class UserOut(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None
    org: str
    roles: list[str]
    disabled: bool
    mfa_enrolled: bool
    must_change_password: bool
    locked: bool
    last_login_at: datetime | None
    created_at: datetime
    customer_id: int | None = None


class UserCreateIn(In):
    username: Username
    display_name: Name
    email: EmailStr | None = None
    org: Literal["provider", "customer"]
    # for a customer user: which customer. May be left out while there is only one, or by a customer administrator.
    customer_id: int | None = Field(default=None, ge=1)
    roles: list[RoleCode] = Field(min_length=1, max_length=10)


class UserPatchIn(In):
    display_name: Name | None = None
    email: EmailStr | None = None
    roles: list[RoleCode] | None = Field(default=None, min_length=1, max_length=10)
    disabled: bool | None = None


class UserCreatedOut(BaseModel):
    user: UserOut
    temporary_password: str


class TempPasswordOut(BaseModel):
    temporary_password: str


class RoleOut(BaseModel):
    code: str
    name: str
    org: str
    description: str
    permissions: list[str]


class AuditOut(BaseModel):
    id: int
    ts: datetime
    actor: str | None
    action: str
    object_type: str | None
    object_id: str | None
    outcome: str
    ip: str | None
    details: dict


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class ChainOut(BaseModel):
    ok: bool
    checked: int
    first_bad_id: int | None


class ComponentHealth(BaseModel):
    name: str
    status: Literal["ok", "degraded", "down", "not_installed"]
    detail: str | None = None


class HealthOut(BaseModel):
    status: Literal["ok", "degraded", "down"]
    version: str
    components: list[ComponentHealth]


class Kpi(BaseModel):
    key: str
    label: str
    value: int | None          # None = no data source yet; never a placeholder number
    hint: str | None = None


class DataSource(BaseModel):
    key: str
    name: str
    kind: str
    status: Literal["connected", "degraded", "not_connected"]
    detail: str | None = None


class TrendPoint(BaseModel):
    ts: datetime
    value: int


class Series(BaseModel):
    key: str
    label: str
    points: list[TrendPoint]


class OverviewOut(BaseModel):
    generated_at: datetime
    kpis: list[Kpi]
    sources: list[DataSource]
    incidents_visible: bool            # false when the role holds no incident data (Platform Administrator)
    incidents: list[dict]              # open incidents, newest first (module 3)
    severity: dict[str, int] | None    # severity breakdown of open alerts (module 3)
    alert_trend: list[Series] | None   # alerts per hour (module 3)
    top_assets: list[dict]             # most affected assets by alert count (24 h)
    recent_alerts: list[dict] = []     # latest Wazuh alerts, medium and above (module 2)
    suppressed_24h: int | None = None  # alerts hidden by suppressions in the last 24 h (still stored)
    threat_origins: list[dict]         # by country: {code, n3, label, lat, lon, count, addresses, by} (attack_map.py)
    attack_map: dict | None = None     # {hours, total, unknown} for the map legend
    sites: list[dict]                  # monitored sites {lat, lon, label} (configured with connectors)
    threat_feed: list[dict]            # latest intelligence items (module 4)
    console_activity: Series           # real: sign-ins per hour over 24 h from the audit log
    health: list[ComponentHealth]


class SuppressionIn(In):
    source: Literal["wazuh", "fortigate", "clear_ndr", "sentinelone", "m365", "paloalto"] = "wazuh"
    rule_id: str | None = Field(default=None, max_length=32, pattern=r"^[0-9A-Za-z_.-]+$")
    agent_name: str | None = Field(default=None, max_length=128)
    rule_group: str | None = Field(default=None, max_length=64)
    reason: str = Field(min_length=5, max_length=300)
    category: Literal["noise", "agent_health", "operational"] = "noise"


class SuppressionOut(BaseModel):
    id: int
    source: str
    rule_id: str | None
    agent_name: str | None
    rule_group: str | None
    reason: str
    category: str
    created_by: str
    created_at: datetime
    matched_24h: int = 0


class IncidentPatch(In):
    status: Literal["new", "acknowledged", "investigating", "resolved", "false_positive"] | None = None
    assignee: str | None = Field(default=None, max_length=64)
    resolution: str | None = Field(default=None, max_length=1000)
    # closes the incident with the analyst's decision (the resolution is the reason)
    disposition: Literal["true_positive", "benign", "false_positive"] | None = None


class IncidentNoteIn(In):
    text: str = Field(min_length=1, max_length=4000)


class IncidentOut(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    rule: str
    code: str | None = None
    subject: str | None = None
    summary: str
    agent_name: str | None
    src_ip: str | None
    mitre_ids: list[str]
    alert_count: int
    first_seen: datetime
    last_seen: datetime
    assignee: str | None
    resolution: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None
    disposition: str | None = None
    disposition_by: str | None = None
    verdict: str | None = None
    verdict_confidence: int | None = None
    verdict_reason: str | None = None
    verdict_action: str | None = None
    verdict_evidence: list = []
    handled_auto: bool = False
    handled_reason: str | None = None
    verdict_score: int | None = None
    ai_score: int | None = None
    ai_agreement: str | None = None
    ai_reasons: list = []
    ai_needs_human: bool = False
    ai_model: str | None = None
    ai_at: datetime | None = None
    ai_proposal: str | None = None
    ai_proposal_reason: str | None = None
    ai_proposal_state: str | None = None
    ai_proposal_by: str | None = None
    ai_proposal_at: datetime | None = None
    risk: int | None = None
    escalation_level: int = 0
    escalated_at: datetime | None = None
    escalation_due_at: datetime | None = None    # when it is escalated (again) unless someone picks it up
    score: int | None = None                     # score engine (scoring.py): 0-100, with the factors counted
    score_factors: list = []
    lane: str | None = None                      # fast / alert / queue / drop
    lane_reason: str | None = None
    score_at: datetime | None = None
    drop_audit: str | None = None                # a person's check of a Drop lane incident: agreed / disagreed
    drop_audit_by: str | None = None
    drop_audit_at: datetime | None = None
    drop_audit_note: str | None = None
    review: dict | None = None                   # the Claude review (review.py): verdict, lane, reasons, next steps
    review_lane: str | None = None
    review_agrees: bool | None = None            # with the score engine's lane
    review_at: datetime | None = None
    review_note: str | None = None               # why there is no review
    cause: str | None = None                     # root cause it is grouped under (causes.py)


class DropAuditIn(In):
    agree: bool
    note: str | None = Field(default=None, max_length=500)


class EscalationPolicyIn(In):
    enabled: bool
    critical: int = Field(ge=0, le=1440)
    high: int = Field(ge=0, le=1440)
    medium: int = Field(ge=0, le=1440)
    low: int = Field(ge=0, le=1440)


class UnsealIn(In):
    """One OpenBao unseal key share (never stored or logged), or reset=true to start the progress again."""
    key: str | None = Field(default=None, min_length=8, max_length=200, repr=False)
    reset: bool = False

    @model_validator(mode="after")
    def _one(self):
        if not self.reset and not self.key:
            raise ValueError("enter your key share")
        return self


class AiQuestionIn(In):
    question: str = Field(min_length=5, max_length=1000)


class KnowledgeDocIn(In):
    title: str = Field(min_length=3, max_length=200)
    body: str = Field(min_length=20, max_length=100_000)


class RunbookDraftIn(In):
    title: str = Field(min_length=5, max_length=200)


class IntegrationSwitchIn(In):
    enabled: bool


class IntegrationValuesIn(In):
    values: dict[str, bool | int | str] = Field(max_length=20)
    code: str | None = Field(default=None, min_length=6, max_length=8)   # fresh MFA code for network changes


class IntegrationCreateIn(In):
    template: str = Field(max_length=32)
    label: str | None = Field(default=None, max_length=80)
    values: dict[str, bool | int | str] = Field(default_factory=dict, max_length=20)
    credentials: dict[str, str] = Field(default_factory=dict, max_length=10)


class CodeIn(In):
    code: str = Field(min_length=6, max_length=8)


class EgressApproveIn(In):
    code: str = Field(min_length=6, max_length=8)


class LookupIn(In):
    value: str = Field(min_length=3, max_length=253)
    incident_id: int | None = None
