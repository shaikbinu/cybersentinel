"""Network Security page: FortiGate and Clear NDR activity from the network connectors (module 8)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.orm import Session

from .. import intel, noise
from ..db import get_db
from ..deps import Principal, require
from ..incidents import blocked_sql
from ..models import Alert, ConnectorStatus, Integration

router = APIRouter(prefix="/network", tags=["network"])
SOURCES = {"fortigate": "FortiGate", "clear_ndr": "Clear NDR"}


def _blocked() -> ColumnElement[bool]:
    return blocked_sql()


@router.get("/summary")
def summary(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=hours)
    # Routine VPN logins are history records, not detections: they stay out of the counts, sources and lists here
    base = (Alert.source.in_(tuple(SOURCES)), Alert.ts >= since, noise.visible(), Alert.rule_id != "fgt-vpn-login")
    blocked = _blocked()

    devices = []
    for name, label in SOURCES.items():
        row = Integration.find(db, name)
        st = ConnectorStatus.find(db, name)
        d = (st.detail or {}) if st else {}
        devices.append({
            "source": name, "label": label, "configured": bool(row and row.secret_fields),
            "enabled": bool(row and row.enabled), "last_success": st.last_success if st else None,
            "last_error": st.last_error if st else None, "device": d.get("device"),
            "address": d.get("address"), "unavailable": d.get("unavailable") or [], "snapshot": d.get("snapshot")})

    totals = {r[0]: {"alerts": r[1], "blocked": r[2], "critical": r[3], "high": r[4]} for r in db.execute(
        select(Alert.source, func.count(), func.count().filter(blocked),
               func.count().filter(Alert.severity == "critical"), func.count().filter(Alert.severity == "high"))
        .where(*base).group_by(Alert.source)).all()}

    rules = []
    for name in SOURCES:
        rules += [{"source": r[0], "rule_id": r[1], "description": r[2], "level": r[3], "count": r[4], "blocked": r[5]}
                  for r in db.execute(
                      select(Alert.source, Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level),
                             func.count(), func.count().filter(blocked))
                      .where(*base, Alert.source == name).group_by(Alert.source, Alert.rule_id)
                      .order_by(func.count().desc()).limit(15)).all()]

    m = intel.Matcher.load(db)
    names = intel.source_names(db)
    talkers = []
    for r in db.execute(select(Alert.src_ip, func.count(), func.count().filter(blocked), func.max(Alert.ts),
                               func.array_agg(func.distinct(Alert.source)))
                        .where(*base, Alert.src_ip.is_not(None)).group_by(Alert.src_ip)
                        .order_by(func.count().desc()).limit(20)).all():
        ind = m.match(r[0])
        talkers.append({"ip": r[0], "count": r[1], "blocked": r[2], "last": r[3], "sources": r[4],
                        "listed_by": names.get(ind.source, ind.source) if ind else None})

    recent = [{"id": a.id, "ts": a.ts, "source": a.source, "severity": a.severity, "level": a.level,
               "rule_id": a.rule_id, "rule": a.rule_description, "device": a.agent_name, "src_ip": a.src_ip,
               "flow": a.location, "blocked": bool(b)}
              for a, b in db.execute(select(Alert, blocked.label("blocked")).where(*base)
                                     .order_by(Alert.ts.desc()).limit(50)).all()]
    admin = [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule_id": a.rule_id, "rule": a.rule_description,
              "device": a.agent_name, "src_ip": a.src_ip, "user": (a.raw or {}).get("user"),
              "interface": (a.raw or {}).get("ui"), "object": (a.raw or {}).get("cfgobj"),
              "change": (a.raw or {}).get("cfgattr")}
             for a in db.execute(select(Alert).where(Alert.source == "fortigate", Alert.ts >= since,
                                                     Alert.rule_groups.any("admin"))
                                 .order_by(Alert.ts.desc()).limit(50)).scalars()]
    bad_sources = sum(1 for (ip,) in db.execute(select(Alert.src_ip).where(*base, Alert.src_ip.is_not(None))
                                                 .group_by(Alert.src_ip).limit(5000)).all() if m.match(ip))
    return {"hours": hours, "devices": devices, "totals": totals, "rules": rules, "talkers": talkers,
            "recent": recent, "admin": admin, "trend": _trend(db, base, hours),
            "kpis": {**_fgt_kpis(db, base), "bad_sources": bad_sources}, "ndr": _ndr(db, base)}


def _trend(db: Session, base: tuple, hours: int) -> dict[str, dict]:
    """Events per time bucket and sensor: hourly for a day, 3-hourly for 3 days, 6-hourly for a week."""
    step = 3600 * (1 if hours <= 24 else 3 if hours <= 72 else 6)
    bucket = func.floor(func.extract("epoch", Alert.ts) / step) * step
    counts: dict[tuple[str, int], int] = {(r[0], int(r[1])): r[2] for r in db.execute(
        select(Alert.source, bucket, func.count()).where(*base).group_by(Alert.source, bucket)).all()}
    end = int(datetime.now(UTC).timestamp()) // step * step
    starts = [end - i * step for i in range(hours * 3600 // step - 1, -1, -1)]
    return {name: {"key": name, "label": f"{label} events per {step // 3600} h", "points": [
        {"ts": datetime.fromtimestamp(t, UTC).isoformat(), "value": counts.get((name, t), 0)} for t in starts]}
        for name, label in SOURCES.items()}


def _fgt_kpis(db: Session, base: tuple) -> dict:
    def n(*where) -> int:
        return db.execute(select(func.count()).select_from(Alert).where(*base, Alert.source == "fortigate", *where)
                          ).scalar_one()
    return {"vpn_failed": n(Alert.rule_id == "fgt-vpn-login-fail"),
            "vpn_ok_after_fail": n(Alert.rule_id == "fgt-vpn-login-ok"),
            "web_blocked": n(Alert.rule_id.like("fgt-web-%")), "ips": n(Alert.rule_id.like("fgt-ips-%"))}


def _ndr(db: Session, base: tuple) -> dict:
    """Clear NDR in more depth: categories, internal hosts and what they triggered, destinations, protocols, and how
    much of what Clear NDR holds is copied here."""
    from ..incidents import _private
    b = (*base, Alert.source == "clear_ndr")
    r = Alert.raw

    def top(col, n: int = 10) -> list[dict]:
        return [{"value": str(v), "count": c} for v, c in db.execute(
            select(col, func.count()).where(*b, col.is_not(None), col != "").group_by(col)
            .order_by(func.count().desc()).limit(n)).all()]
    cat = r["alert"]["category"].astext
    dst = r["dest_ip"].astext
    proto = func.coalesce(func.nullif(r["app_proto"].astext, "failed"), r["proto"].astext)
    from ..ndr_findings import dns_servers
    dns = dns_servers(db)
    hosts = []
    for ip, c, sigs in db.execute(select(Alert.src_ip, func.count(), func.array_agg(func.distinct(
            Alert.rule_description))).where(*b, Alert.src_ip.is_not(None)).group_by(Alert.src_ip)
            .order_by(func.count().desc()).limit(40)).all():
        if _private(ip):
            sigs = sorted(sigs or [])
            hosts.append({"ip": ip, "count": c, "signatures": sigs[:5], "more": max(0, len(sigs) - 5),
                          "dns_server": ip in dns})
        if len(hosts) >= 12:
            break
    sev = dict(db.execute(select(Alert.severity, func.count()).where(*b).group_by(Alert.severity)).all())
    st = ConnectorStatus.find(db, "clear_ndr")
    d = (st.detail or {}) if st else {}
    return {"categories": top(cat), "destinations": top(dst), "protocols": top(proto, 8), "hosts": hosts,
            "severity": sev, "coverage": {"day_total": d.get("day_total"), "severity_copied": d.get("severity_copied"),
                                          "catching_up": bool(d.get("catching_up")), "cursor": d.get("cursor")}}


def _direction(src: str | None, dst: str | None) -> str | None:
    from ..incidents import _private
    if not src or not dst:
        return None
    s, d = _private(src), _private(dst)
    return {(True, False): "outbound", (False, True): "inbound", (True, True): "internal"}.get((s, d), "external")


def _fields(a: Alert) -> dict:
    """The fields an analyst needs from one FortiGate or Clear NDR event (user names are data here, never titles)."""
    r = a.raw or {}
    if a.source == "clear_ndr":
        al = r.get("alert") if isinstance(r.get("alert"), dict) else {}
        http = r.get("http") if isinstance(r.get("http"), dict) else {}
        src, dst = r.get("src_ip"), r.get("dest_ip")
        return {"src_ip": src, "src_port": r.get("src_port"), "dst_ip": dst, "dst_port": r.get("dest_port"),
                "direction": _direction(src, dst), "protocol": r.get("app_proto") or r.get("proto"),
                "host": http.get("hostname"), "url": http.get("url"), "category": al.get("category"),
                "action": al.get("action") or "allowed", "signature": al.get("signature")}
    src = r.get("remip") or r.get("srcip")
    dst = r.get("dstip") or r.get("locip")
    url = (str(r.get("hostname") or "") + str(r.get("url") or "")) or None
    return {"src_ip": src, "src_port": r.get("srcport"), "src_name": r.get("srcname"),
            "src_country": r.get("srccountry"), "user": r.get("user") or r.get("unauthuser"),
            "dst_ip": dst, "dst_port": r.get("dstport"), "dst_country": r.get("dstcountry"),
            "direction": "inbound" if a.rule_id.startswith("fgt-vpn") else _direction(src, dst),
            "service": r.get("service"), "host": r.get("hostname"), "url": url, "category": r.get("catdesc"),
            "action": r.get("action"), "policy": r.get("policyid"), "reason": r.get("reason") or r.get("msg"),
            "interface": r.get("srcintf"), "tunnel": r.get("tunneltype")}


def _top(values, n: int = 8) -> list[dict]:
    from collections import Counter
    return [{"value": str(v), "count": c} for v, c in Counter(v for v in values if v not in (None, "")).most_common(n)]


@router.get("/events")
def events(source: str = Query(..., pattern="^(fortigate|clear_ndr)$"), rule_id: str = Query(..., max_length=32),
           hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
           db: Session = Depends(get_db)):
    """The latest events of one detection with their fields, and who and where they came from."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    rows = db.execute(select(Alert).where(Alert.source == source, Alert.rule_id == rule_id, Alert.ts >= since,
                                          noise.visible()).order_by(Alert.ts.desc()).limit(2000)).scalars().all()
    fields = [_fields(a) for a in rows]
    out = {"total": len(rows), "distinct_sources": len({f["src_ip"] for f in fields if f.get("src_ip")}),
           "top_sources": _top(f.get("src_ip") for f in fields), "top_countries": _top(f.get("src_country")
                                                                                      for f in fields),
           "top_users": _top(f.get("user") for f in fields), "top_destinations": _top(
               f.get("url") or f.get("dst_ip") for f in fields),
           "directions": _top(f.get("direction") for f in fields),
           "events": [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule": a.rule_description, **f}
                      for a, f in zip(rows[:25], fields[:25], strict=True)]}
    if rule_id == "fgt-vpn-login-fail":
        from ..connectors.fortigate import VPN_OK
        out["successes"] = db.execute(select(func.count()).select_from(Alert).where(
            Alert.source == "fortigate", Alert.rule_id == VPN_OK, Alert.ts >= since)).scalar_one()
    return out
