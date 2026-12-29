"""ORM models for the core and audit schemas (design section 18)."""

import uuid
from datetime import UTC, date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    FetchedValue,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, REAL, UUID, insert
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from .ids import uuid7


class Base(DeclarativeBase):
    pass


class NamedPerCustomer:
    """For the tables whose rows are named within one customer (an integration, a connector's status): the
    database key is (name, customer_id). A session that works for one customer sees one row per name. A session
    that works for the whole platform may see one per customer; find() then gives the first customer's, where
    Session.get() would refuse to choose."""

    @classmethod
    def find(cls, db: Session, name: str):
        # populate_existing: a session that changed customer must not be handed the row it loaded for the last one
        q = select(cls).where(cls.name == name).order_by(cls.customer_id).limit(1)
        return db.execute(q.execution_options(populate_existing=True)).scalar_one_or_none()


class Customer(Base):
    """An organisation whose estate is monitored. Customer-owned tables carry its id in customer_id, and the
    database shows a session only the rows of the customer it works for (db.py, migration 0033)."""
    __tablename__ = "customers"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    slug: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = {"schema": "core"}

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(128))
    email: Mapped[str | None] = mapped_column(String(254))
    org: Mapped[str] = mapped_column(String(16))
    # the one customer a customer user belongs to; empty for provider staff (the database enforces both)
    customer_id: Mapped[int | None] = mapped_column(Integer)
    password_hash: Mapped[str] = mapped_column(Text)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    roles: Mapped[list["UserRole"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )

    @property
    def role_codes(self) -> list[str]:
        return sorted(r.role_code for r in self.roles)


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = {"schema": "core"}

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("core.users.id", ondelete="CASCADE"), primary_key=True
    )
    role_code: Mapped[str] = mapped_column(String(64), ForeignKey("core.roles.code"), primary_key=True)
    granted_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    user: Mapped[User] = relationship(back_populates="roles")


class RoleRow(Base):
    __tablename__ = "roles"
    __table_args__ = {"schema": "core"}

    code: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    org: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)


class PermissionRow(Base):
    __tablename__ = "permissions"
    __table_args__ = {"schema": "core"}

    code: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = {"schema": "core"}

    role_code: Mapped[str] = mapped_column(
        String(64), ForeignKey("core.roles.code", ondelete="CASCADE"), primary_key=True
    )
    permission_code: Mapped[str] = mapped_column(
        String(64), ForeignKey("core.permissions.code", ondelete="CASCADE"), primary_key=True
    )


class SessionRow(Base):
    __tablename__ = "sessions"
    __table_args__ = {"schema": "core"}

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("core.users.id", ondelete="CASCADE"))
    mfa_ok: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(512))
    # the customer a provider user picked for this session; empty: all customers
    scope_customer_id: Mapped[int | None] = mapped_column(Integer)

    user: Mapped[User] = relationship(lazy="joined")


class Setting(Base):
    __tablename__ = "settings"
    __table_args__ = {"schema": "core"}

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    # Empty: the platform's value, the default for every customer. Else that customer's own value; the database
    # key is (key, customer_id), and a new row takes the session's customer. Two rows can share a key, so the rows
    # are read and written with read() and write() below, never as objects.
    customer_id: Mapped[int | None] = mapped_column(Integer, server_default=FetchedValue())
    value: Mapped[dict] = mapped_column(JSONB)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    @classmethod
    def read(cls, db: Session, key: str) -> tuple[dict, datetime | None]:
        """The value of one setting as this session sees it, and when it was saved ({} and None: never saved).
        A session that works for one customer gets that customer's own value, else the platform's. A platform
        session gets the platform's value, else the first customer's."""
        from .db import scope_of
        order = cls.customer_id.asc()
        order = order.nulls_first() if scope_of(db) is None else order.nulls_last()
        row = db.execute(select(cls.value, cls.updated_at).where(cls.key == key).order_by(order).limit(1)).first()
        if row is None or not isinstance(row.value, dict):
            return {}, None
        return dict(row.value), row.updated_at

    @classmethod
    def write(cls, db: Session, key: str, value: dict, user_id: uuid.UUID | None = None) -> None:
        """Save the session's own value: a customer's own row, or the platform's from a platform session. The
        caller commits."""
        changed = {"value": value, "updated_by": user_id, "updated_at": datetime.now(UTC)}
        stmt = insert(cls).values(key=key, **changed)
        db.execute(stmt.on_conflict_do_update(index_elements=["key", "customer_id"], set_=changed))


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = {"schema": "audit"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str | None] = mapped_column(String(64))
    object_id: Mapped[str | None] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(16))
    ip: Mapped[str | None] = mapped_column(INET)
    trace_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict] = mapped_column(JSONB)
    prev_hash: Mapped[bytes] = mapped_column(LargeBinary)
    hash: Mapped[bytes] = mapped_column(LargeBinary)


class FeedItem(Base):
    __tablename__ = "feed_items"
    __table_args__ = (UniqueConstraint("source", "external_id"), {"schema": "intel"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    external_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    summary: Mapped[str | None] = mapped_column(String(1000))
    severity: Mapped[str] = mapped_column(String(16))
    exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    url: Mapped[str | None] = mapped_column(String(500))
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FeedStatus(Base):
    __tablename__ = "feed_status"
    __table_args__ = {"schema": "intel"}

    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Empty: a feed the platform runs for every customer. Else the customer whose source this is; the database key
    # is (source, customer_id), and a new row takes the session's customer.
    customer_id: Mapped[int | None] = mapped_column(Integer, server_default=FetchedValue())
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(500))
    items_total: Mapped[int] = mapped_column(Integer, default=0)

    @classmethod
    def find(cls, db: Session, source: str):
        """The status of one source as this session sees it: its customer's own row before a platform row. A
        platform session may see one per customer and gets the first customer's, where Session.get() would refuse
        to choose."""
        q = select(cls).where(cls.source == source).order_by(cls.customer_id.asc().nulls_last()).limit(1)
        return db.execute(q.execution_options(populate_existing=True)).scalar_one_or_none()


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("source", "kind", "value"), {"schema": "intel"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(String(300), default="")
    severity: Mapped[str] = mapped_column(String(16), default="high")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("source", "external_id"), {"schema": "events"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    external_id: Mapped[str] = mapped_column(String(200))
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    severity: Mapped[str] = mapped_column(String(16))
    level: Mapped[int] = mapped_column(Integer)
    rule_id: Mapped[str] = mapped_column(String(32))
    rule_description: Mapped[str] = mapped_column(String(300))
    rule_groups: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    mitre_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    mitre_tactics: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    agent_id: Mapped[str | None] = mapped_column(String(32))
    agent_name: Mapped[str | None] = mapped_column(String(128))
    agent_ip: Mapped[str | None] = mapped_column(String(64))
    src_ip: Mapped[str | None] = mapped_column(String(64))
    location: Mapped[str | None] = mapped_column(String(300))
    raw: Mapped[dict] = mapped_column(JSONB)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class M365SigninSeen(Base):
    """Where an account has signed in successfully to Microsoft 365 (module 8): the per-account baseline."""
    __tablename__ = "m365_signin_seen"
    __table_args__ = {"schema": "events"}

    account: Mapped[str] = mapped_column(String(256), primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    country: Mapped[str | None] = mapped_column(String(8))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    successes: Mapped[int] = mapped_column(Integer, default=1)


class ExposedAccount(Base):
    """An own email account checked against public breach data (dark web and exposure monitoring)."""
    __tablename__ = "exposed_accounts"
    __table_args__ = {"schema": "events"}

    source: Mapped[str] = mapped_column(String(64), primary_key=True)     # the integration that checked it
    account: Mapped[str] = mapped_column(String(256), primary_key=True)
    exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    breaches: Mapped[list] = mapped_column(JSONB, default=list)          # [{name, date, data, password_risk}]
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # first found exposed
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DarkwebImport(Base):
    """A dark web / infostealer report loaded by an administrator (CSV or JSON)."""
    __tablename__ = "darkweb_imports"
    __table_args__ = {"schema": "events"}

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(200))
    label: Mapped[str | None] = mapped_column(String(120))
    imported_by: Mapped[str] = mapped_column(String(64))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rows: Mapped[int] = mapped_column(Integer, default=0)
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)


class DarkwebRecord(Base):
    """One dark web finding: stolen credential (infostealer), access for sale, leak or mention. No passwords."""
    __tablename__ = "darkweb_records"
    __table_args__ = {"schema": "events"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source: Mapped[str] = mapped_column(String(64))
    key: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(24))          # stealer_log | for_sale | breach | mention | domain_summary
    account: Mapped[str] = mapped_column(String(256), default="")
    site: Mapped[str] = mapped_column(String(500), default="")
    site_host: Mapped[str] = mapped_column(String(255), default="")
    category: Mapped[str] = mapped_column(String(16), default="other")   # own | m365 | remote | other
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    infected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    machine: Mapped[str | None] = mapped_column(String(128))
    ip: Mapped[str | None] = mapped_column(String(64))
    venue: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str | None] = mapped_column(String(64))
    password_included: Mapped[bool] = mapped_column(Boolean, default=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    import_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("events.darkweb_imports.id",
                                                                      ondelete="CASCADE"))
    found_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = {"schema": "assets"}

    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    external_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    ip: Mapped[str | None] = mapped_column(String(64))
    os: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32))
    version: Mapped[str | None] = mapped_column(String(64))
    groups: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)   # SentinelOne: mode, state, machine type


class AdComputer(Base):
    """Computer objects of the latest Active Directory assessment (to match against endpoint agents)."""
    __tablename__ = "ad_computers"
    __table_args__ = {"schema": "assets"}

    dn: Mapped[str] = mapped_column(String(512), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))            # host name, lower case, without the domain
    dns: Mapped[str | None] = mapped_column(String(256))
    os: Mapped[str | None] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_logon: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    is_dc: Mapped[bool] = mapped_column(Boolean, default=False)


class Vulnerability(Base):
    """A vulnerable package on one host (Wazuh vulnerability detector), replaced on every scan read."""
    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("source", "agent_id", "cve", "package"), {"schema": "assets"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    agent_id: Mapped[str] = mapped_column(String(64))
    host: Mapped[str] = mapped_column(String(128))
    os: Mapped[str | None] = mapped_column(String(128))
    cve: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    score: Mapped[float | None] = mapped_column(REAL)
    package: Mapped[str] = mapped_column(String(200), default="")
    version: Mapped[str | None] = mapped_column(String(100))
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    description: Mapped[str | None] = mapped_column(String(500))
    reference: Mapped[str | None] = mapped_column(String(500))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Kev(Base):
    """CISA Known Exploited Vulnerabilities catalogue (all entries), for matching."""
    __tablename__ = "kev"
    __table_args__ = {"schema": "intel"}

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    date_added: Mapped[date | None] = mapped_column(Date)
    due_date: Mapped[date | None] = mapped_column(Date)
    ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    product: Mapped[str | None] = mapped_column(String(200))
    name: Mapped[str | None] = mapped_column(String(300))


class ConnectorStatus(NamedPerCustomer, Base):
    __tablename__ = "connector_status"
    __table_args__ = {"schema": "core"}

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())   # the session's customer
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(500))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)


class AlertSuppression(Base):
    __tablename__ = "alert_suppressions"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32), default="wazuh")
    rule_id: Mapped[str | None] = mapped_column(String(32))
    agent_name: Mapped[str | None] = mapped_column(String(128))
    rule_group: Mapped[str | None] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(32), default="noise")
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class NoiseProposal(Base):
    """The local AI's view on one noisy rule (ai_digest.py): a suppression proposal a person accepts or rejects,
    or "kept" when the AI says the alerts carry signal. Accepting creates a normal, audited suppression."""
    __tablename__ = "noise_proposals"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    source: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(32))
    agent_name: Mapped[str | None] = mapped_column(String(128))     # set: only on this host
    description: Mapped[str | None] = mapped_column(String(300))
    level: Mapped[int | None] = mapped_column(Integer)
    count_24h: Mapped[int] = mapped_column(Integer, default=0)
    agents: Mapped[int] = mapped_column(Integer, default=0)
    category: Mapped[str] = mapped_column(String(32), default="noise")
    reason: Mapped[str] = mapped_column(String(1000), default="")
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending / accepted / rejected / kept
    ai_request_id: Mapped[int | None] = mapped_column(BigInteger)
    model: Mapped[str | None] = mapped_column(String(128))
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    suppression_id: Mapped[int | None] = mapped_column(BigInteger)


class ResponseAction(Base):
    """One requested containment action (response.py): asked for by one person, approved by another with a fresh
    authentication code, then carried out and, when needed, undone. Every step is also in the audit log."""
    __tablename__ = "response_actions"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    action: Mapped[str] = mapped_column(String(32))
    system: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(256))
    reason: Mapped[str] = mapped_column(String(1000))
    incident_id: Mapped[int | None] = mapped_column(BigInteger)
    # pending / approved / rejected / cancelled / expired / done / undone, and for actions Cyber Sentinel carries
    # out itself: failed (the attempt did not work) / undoing (reconnect asked, the connector has not done it yet)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    auto: Mapped[bool] = mapped_column(Boolean, default=False)          # decided at approval: carried out by us
    agent_id: Mapped[str | None] = mapped_column(String(64))            # the SentinelOne agent it applies to
    error: Mapped[str | None] = mapped_column(String(500))              # why the last attempt failed
    undo_requested_by: Mapped[str | None] = mapped_column(String(64))
    undo_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_by: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[str | None] = mapped_column(String(64))          # who approved or rejected
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(String(500))
    self_approved: Mapped[bool] = mapped_column(Boolean, default=False)  # only possible with a single approver
    closed_by: Mapped[str | None] = mapped_column(String(64))           # who withdrew it
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_note: Mapped[str | None] = mapped_column(String(500))
    done_by: Mapped[str | None] = mapped_column(String(64))
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    done_note: Mapped[str | None] = mapped_column(String(1000))
    undone_by: Mapped[str | None] = mapped_column(String(64))
    undone_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    undone_note: Mapped[str | None] = mapped_column(String(1000))


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = {"schema": "events"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())   # the session's customer
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(24), default="new")
    rule: Mapped[str] = mapped_column(String(64))
    code: Mapped[str | None] = mapped_column(String(16))          # rule code shown on the Alerts page, e.g. ID-01
    subject: Mapped[str | None] = mapped_column(String(256))      # the account, host or address it is about
    dedup_key: Mapped[str] = mapped_column(String(300))
    summary: Mapped[str] = mapped_column(String(1000), default="")
    agent_name: Mapped[str | None] = mapped_column(String(128))
    src_ip: Mapped[str | None] = mapped_column(String(64))
    mitre_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    assignee: Mapped[str | None] = mapped_column(String(64))
    resolution: Mapped[str | None] = mapped_column(String(1000))
    # the analyst's decision when closing: true_positive | benign | false_positive
    disposition: Mapped[str | None] = mapped_column(String(24))
    disposition_by: Mapped[str | None] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Verdict (verdict.py): confirmed / likely / check / expected / false_positive, with reason, evidence and action
    verdict: Mapped[str | None] = mapped_column(String(24))
    verdict_confidence: Mapped[int | None] = mapped_column(Integer)
    verdict_reason: Mapped[str | None] = mapped_column(String(1000))
    verdict_action: Mapped[str | None] = mapped_column(String(1000))
    verdict_evidence: Mapped[list] = mapped_column(JSONB, default=list)
    verdict_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    handled_auto: Mapped[bool] = mapped_column(Boolean, default=False)       # off the "Needs action" queue
    handled_reason: Mapped[str | None] = mapped_column(String(500))
    handled_override: Mapped[bool] = mapped_column(Boolean, default=False)   # a person moved it back: never auto again
    verdict_score: Mapped[int | None] = mapped_column(Integer)               # the rule verdict's risk, 0-100
    # Local AI risk score (ai_risk.py): advisory; it may raise attention, never close or hide an incident
    ai_score: Mapped[int | None] = mapped_column(Integer)
    ai_agreement: Mapped[str | None] = mapped_column(String(16))            # agree / higher / lower than the rule
    ai_reasons: Mapped[list] = mapped_column(JSONB, default=list)
    ai_needs_human: Mapped[bool] = mapped_column(Boolean, default=False)
    ai_basis: Mapped[str | None] = mapped_column(String(64))                # verdict and alert count it scored
    ai_model: Mapped[str | None] = mapped_column(String(64))
    ai_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # AI triage proposal (ai_risk.py): a suggestion a person accepts or rejects; never carried out on its own
    ai_proposal: Mapped[str | None] = mapped_column(String(32))   # close_benign / close_false_positive / escalate
    ai_proposal_reason: Mapped[str | None] = mapped_column(String(1000))
    ai_proposal_state: Mapped[str | None] = mapped_column(String(16))      # pending / accepted / rejected
    ai_proposal_by: Mapped[str | None] = mapped_column(String(64))         # who accepted or rejected it
    ai_proposal_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ai_proposal_rejected: Mapped[list] = mapped_column(JSONB, default=list)  # kinds a person rejected: not again
    # Escalation timers (escalation.py): 1 = not picked up within the severity's timer, 2 = within twice the timer
    escalation_level: Mapped[int] = mapped_column(Integer, default=0)
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Score engine (scoring.py): the factors counted from the evidence pack, their sum and the lane
    score: Mapped[int | None] = mapped_column(Integer)                      # 0-100
    score_factors: Mapped[list] = mapped_column(JSONB, default=list)        # [{key, label, points, detail}]
    lane: Mapped[str | None] = mapped_column(String(8))                     # fast / alert / queue / drop
    lane_reason: Mapped[str | None] = mapped_column(String(300))
    score_basis: Mapped[str | None] = mapped_column(String(120))            # what it was scored on
    score_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A person's check of a Drop lane incident: agreed / disagreed
    drop_audit: Mapped[str | None] = mapped_column(String(16))
    drop_audit_by: Mapped[str | None] = mapped_column(String(64))
    drop_audit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    drop_audit_note: Mapped[str | None] = mapped_column(String(500))
    # Claude review (review.py): advisory, next to the score engine's lane; never changes the incident by itself
    review: Mapped[dict | None] = mapped_column(JSONB)                      # verdict, lane, reasons, next steps
    review_lane: Mapped[str | None] = mapped_column(String(8))              # the lane the review would choose
    review_agrees: Mapped[bool | None] = mapped_column(Boolean)             # with the score engine's lane
    review_basis: Mapped[str | None] = mapped_column(String(64))            # what was reviewed
    review_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))   # the last review or attempt
    # Root cause (causes.py): the customer weakness that fully explains this incident; groups it under one issue
    cause: Mapped[str | None] = mapped_column(String(48))
    review_note: Mapped[str | None] = mapped_column(String(500))            # why there is no review, in words


class Notification(Base):
    """A message for one notification channel (notify.py): sent at most once per channel, incident and event."""
    __tablename__ = "notifications"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    channel: Mapped[str] = mapped_column(String(80))          # the integration's name, e.g. teams-1
    event: Mapped[str] = mapped_column(String(32))            # incident / escalation-1 / escalation-2
    incident_id: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(16), default="pending")   # pending / sent / error / skipped
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_attempt: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(String(500))


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    __table_args__ = {"schema": "events"}

    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("events.incidents.id", ondelete="CASCADE"),
                                             primary_key=True)
    alert_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("events.alerts.id", ondelete="CASCADE"),
                                          primary_key=True)


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    __table_args__ = {"schema": "events"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("events.incidents.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    author: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    text: Mapped[str] = mapped_column(String(4000))


class IncidentEvidence(Base):
    """One dated fact a collector found for an incident (evidence.py): what happened, on which computer, whether it
    points to an attack, and a reference back to the record it was read from."""
    __tablename__ = "incident_evidence"
    __table_args__ = (UniqueConstraint("incident_id", "collector", "ref"), {"schema": "events"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())   # the incident's customer
    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("events.incidents.id", ondelete="CASCADE"))
    collector: Mapped[str] = mapped_column(String(32))
    ref: Mapped[str] = mapped_column(String(220))          # e.g. wazuh:<index>/<document id>
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))          # process / file / registry / logon / network / ...
    host: Mapped[str | None] = mapped_column(String(128))
    text: Mapped[str] = mapped_column(String(600))
    weight: Mapped[str] = mapped_column(String(8), default="neutral")   # for / against / neutral
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


class EvidenceRun(Base):
    """What one collector reported for one incident: pending, collected, nothing (found), failed."""
    __tablename__ = "incident_evidence_runs"
    __table_args__ = {"schema": "events"}

    incident_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("events.incidents.id", ondelete="CASCADE"),
                                             primary_key=True)
    collector: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())   # the incident's customer
    status: Mapped[str] = mapped_column(String(16), default="pending")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    requested_by: Mapped[str] = mapped_column(String(64), default="system")
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    facts: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int | None] = mapped_column(Integer)      # events that matched in the source, before the limit
    note: Mapped[str | None] = mapped_column(String(500))
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AiRequest(Base):
    """One request to a model through the AI Gateway (module 5): the AI decision audit trail."""
    __tablename__ = "ai_requests"
    __table_args__ = {"schema": "core"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # The session's customer, or the customer of the incident the request is about when a platform session asks
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    username: Mapped[str] = mapped_column(String(64))
    purpose: Mapped[str] = mapped_column(String(64))
    object_type: Mapped[str | None] = mapped_column(String(32))
    object_id: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="running")
    model: Mapped[str | None] = mapped_column(String(128))
    prompt: Mapped[str] = mapped_column(Text)
    prompt_sha256: Mapped[str] = mapped_column(String(64))
    response: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(String(500))
    prompt_tokens: Mapped[int | None] = mapped_column(Integer)
    completion_tokens: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    trigger: Mapped[str] = mapped_column(String(8), default="user")   # user | auto
    alert_count: Mapped[int | None] = mapped_column(Integer)          # incident size when summarised
    refs: Mapped[list] = mapped_column(JSONB, default=list)            # knowledge used: [{source, ref, title}]
    provider: Mapped[str] = mapped_column(String(16), default="local")  # local (this server) | claude


class KnowledgeDoc(Base):
    """A runbook or note written by the team for the AI knowledge search (module 6)."""
    __tablename__ = "knowledge_docs"
    __table_args__ = {"schema": "intel"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # Empty: written for every customer (by provider staff working for all of them). Else that customer's own.
    customer_id: Mapped[int | None] = mapped_column(Integer, server_default=FetchedValue())
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    status: Mapped[str] = mapped_column(String(16), default="approved")   # approved | draft | rejected
    origin: Mapped[str] = mapped_column(String(8), default="human")       # human | ai
    pattern: Mapped[str | None] = mapped_column(String(128))              # incident pattern an AI draft covers
    source_incidents: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    approved_by: Mapped[str | None] = mapped_column(String(64))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ai_request_id: Mapped[int | None] = mapped_column(BigInteger)


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    __table_args__ = (UniqueConstraint("source", "ref", "chunk_no"), {"schema": "intel"})

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    # The customer of the incident or runbook the text comes from; empty for what every customer shares (KEV,
    # runbooks written for all customers).
    customer_id: Mapped[int | None] = mapped_column(Integer, server_default=FetchedValue())
    source: Mapped[str] = mapped_column(String(16))
    ref: Mapped[str] = mapped_column(String(64))
    chunk_no: Mapped[int] = mapped_column(Integer, default=0)
    title: Mapped[str] = mapped_column(String(300))
    text: Mapped[str] = mapped_column(Text)
    content_sha: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    embedding: Mapped[list[float]] = mapped_column(ARRAY(REAL))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Integration(NamedPerCustomer, Base):
    """On/off switch, settings and credential metadata for one integration (secrets live in OpenBao)."""
    __tablename__ = "integrations"
    __table_args__ = {"schema": "core"}

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[int] = mapped_column(Integer, server_default=FetchedValue())   # the session's customer
    shared: Mapped[bool] = mapped_column(Boolean, default=False)   # one for all customers; every session sees it
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    settings: Mapped[dict] = mapped_column(JSONB, default=dict)
    secret_fields: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    secret_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    secret_updated_by: Mapped[str | None] = mapped_column(String(64))
    test_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    test_requested_by: Mapped[str | None] = mapped_column(String(64))
    test_result: Mapped[dict | None] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    template: Mapped[str | None] = mapped_column(String(32))     # set for integrations added on the page
    label: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(64))


class EgressHost(Base):
    """An internet destination an integration needs; approved on the server (step 35), never from the console."""
    __tablename__ = "egress_hosts"
    __table_args__ = {"schema": "core"}

    host: Mapped[str] = mapped_column(String(253), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    requested_by: Mapped[str] = mapped_column(String(64))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[str | None] = mapped_column(String(64))


class Lookup(Base):
    """One indicator looked up at one service (enrichment). Only the indicator value leaves the deployment."""
    __tablename__ = "lookups"
    __table_args__ = {"schema": "intel"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    trigger: Mapped[str] = mapped_column(String(8), default="user")
    incident_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("events.incidents.id", ondelete="SET NULL"))
    requested_by: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verdict: Mapped[str | None] = mapped_column(String(16))
    summary: Mapped[str | None] = mapped_column(String(300))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    link: Mapped[str | None] = mapped_column(String(500))


class AdAssessment(Base):
    """One read-only Active Directory assessment run (module 7)."""
    __tablename__ = "assessments"
    __table_args__ = {"schema": "ad"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(16), default="requested")
    kind: Mapped[str] = mapped_column(String(16), default="standard")       # standard | deep (on demand only)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")
    requested_by: Mapped[str] = mapped_column(String(64), default="system")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    domain: Mapped[str | None] = mapped_column(String(253))
    dc: Mapped[str | None] = mapped_column(String(64))
    score: Mapped[int | None] = mapped_column(Integer)
    counts: Mapped[dict] = mapped_column(JSONB, default=dict)
    error: Mapped[str | None] = mapped_column(String(500))


class AdFinding(Base):
    __tablename__ = "findings"
    __table_args__ = {"schema": "ad"}

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    assessment_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("ad.assessments.id", ondelete="CASCADE"))
    check_id: Mapped[str] = mapped_column(String(48))
    category: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    count: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(String(1000), default="")
    recommendation: Mapped[str] = mapped_column(String(1000), default="")
    objects: Mapped[list] = mapped_column(JSONB, default=list)
