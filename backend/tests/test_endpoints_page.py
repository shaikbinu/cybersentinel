# ruff: noqa: E501
"""Endpoint Security page: agents of both sources, coverage, and SentinelOne activity even without threats."""

from datetime import UTC, datetime, timedelta

from cybersentinel.models import ConnectorStatus, Endpoint


def test_endpoint_summary_shows_quiet_sentinelone(db, client, login_as):
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="sentinelone", last_attempt=now, last_success=now,
                           detail={"threats_read": 0, "new_alerts": 0, "agents": 2, "console": "https://x.sentinelone.net"}))
    for src, ext, name, seen in (("wazuh", "001", "srv-db", now), ("wazuh", "002", "PC-01", now),
                                 ("sentinelone", "a1", "PC-01.corp.example", now), ("sentinelone", "a2", "PC-02", now - timedelta(days=9))):
        db.add(Endpoint(source=src, external_id=ext, name=name, status="active", groups=[], last_seen=seen, updated_at=now))
    db.commit()
    login_as(["soc_analyst"])
    d = client.get("/api/v1/endpoints/summary").json()
    s1 = next(c for c in d["connectors"] if c["source"] == "sentinelone")
    assert s1["state"] == "connected" and s1["agents"] == 2 and s1["stale"] == 1 and s1["threats"] == 0 and s1["threats_last_pass"] == 0
    assert d["coverage"] == {"both": 1, "wazuh_only": ["srv-db"], "sentinelone_only": ["pc-02"]}
    assert d["threats"] == [] and len(d["agents"]) == 4
