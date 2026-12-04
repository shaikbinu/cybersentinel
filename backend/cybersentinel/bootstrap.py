"""Start-up tasks: database migrations and syncing the role/permission catalogue into the database."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import rbac
from .models import PermissionRow, RolePermission, RoleRow

BACKEND_DIR = Path(__file__).resolve().parent.parent


def migrate(url: str | None = None) -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    if url:
        cfg.attributes["url"] = url
    command.upgrade(cfg, "head")


def sync_catalogue(db: Session) -> None:
    for code, desc in rbac.PERMISSIONS.items():
        db.execute(insert(PermissionRow).values(code=code, description=desc)
                   .on_conflict_do_update(index_elements=["code"], set_={"description": desc}))
    for r in rbac.ROLES.values():
        db.execute(insert(RoleRow).values(code=r.code, name=r.name, org=r.org, description=r.description)
                   .on_conflict_do_update(index_elements=["code"],
                                          set_={"name": r.name, "org": r.org, "description": r.description}))
    db.execute(delete(RolePermission))
    for r in rbac.ROLES.values():
        for perm in sorted(r.permissions):
            db.add(RolePermission(role_code=r.code, permission_code=perm))
    db.commit()
