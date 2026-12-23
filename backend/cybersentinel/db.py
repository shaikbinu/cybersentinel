"""Database engine, sessions and the customer scope.

Customer scope (migration 0033): a session that works for one customer says so with the setting cs.customer_id, and
the database then shows it only that customer's rows. The setting lasts for one transaction, so it is put back at
the start of every transaction; a pooled connection never carries it to the next user. A session without a scope
works for the whole platform (collectors, command line, provider staff who have not picked a customer).

The scope comes from the session itself (set_scope) or, for sessions opened elsewhere during the same request or
its background work, from the request's context (bind_request_scope, customer_scope).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings

_KEY = "customer_id"
_SET = text("SELECT set_config('cs.customer_id', :v, true)")
_context_scope: ContextVar[int | None] = ContextVar("cs_customer_scope", default=None)


@lru_cache
def get_engine() -> Engine:
    s = get_settings()
    return create_engine(s.sqlalchemy_url(), pool_size=s.db_pool_size, pool_pre_ping=True, future=True)


def scope_of(db: Session) -> int | None:
    """The customer this session works for; None means the whole platform."""
    if _KEY in db.info:
        return db.info[_KEY]
    return _context_scope.get()


def _apply_scope(session: Session, transaction, connection) -> None:
    """Runs at the start of every transaction of every session."""
    cid = scope_of(session)
    if cid is not None:
        connection.execute(_SET, {"v": str(cid)})


@lru_cache
def _sessionmaker() -> sessionmaker[Session]:
    maker = sessionmaker(bind=get_engine(), expire_on_commit=False)
    event.listen(maker, "after_begin", _apply_scope)
    return maker


def set_scope(db: Session, customer_id: int | None) -> None:
    """Make this session work for one customer (None: the whole platform), from now on and in later transactions."""
    db.info[_KEY] = customer_id
    db.execute(_SET, {"v": "" if customer_id is None else str(customer_id)})


def bind_request_scope(customer_id: int | None) -> None:
    """Give the current request's customer to every session opened later in the same request, including its
    background work. Call it from async code: a value set inside a worker thread is lost when the thread returns."""
    _context_scope.set(customer_id)


@contextmanager
def customer_scope(customer_id: int | None) -> Iterator[None]:
    """Sessions opened inside the block work for this customer (for work done once per customer)."""
    token = _context_scope.set(customer_id)
    try:
        yield
    finally:
        _context_scope.reset(token)


@contextmanager
def platform_scope(db: Session) -> Iterator[None]:
    """Run a few statements across all customers, then go back to the session's own customer. Only for records
    that belong to the platform as a whole, such as the audit chain."""
    cid = scope_of(db)
    if cid is None:
        yield
        return
    db.execute(_SET, {"v": ""})
    try:
        yield
    finally:
        db.execute(_SET, {"v": str(cid)})


def get_db() -> Iterator[Session]:
    db = _sessionmaker()()
    try:
        yield db
    finally:
        db.close()
