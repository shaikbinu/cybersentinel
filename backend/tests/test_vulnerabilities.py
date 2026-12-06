# ruff: noqa: E501
"""Vulnerabilities page: Wazuh vulnerability state, CISA KEV matching, findings VU-01/VU-02, CSV export."""

from datetime import UTC, datetime

import pytest

from cybersentinel import feeds, vulns
from cybersentinel.models import AuditLog, FeedStatus, Kev, Vulnerability

NOW = datetime(2026, 12, 6, 12, tzinfo=UTC)


def doc(agent_id, host, cve, sev, pkg, score=None):
    return {"agent": {"id": agent_id, "name": host}, "host": {"os": {"full": "Ubuntu 24.04.1 LTS"}},
            "package": {"name": pkg, "version": "1.0"},
            "vulnerability": {"id": cve, "severity": sev, "score": {"base": score}, "description": "x" * 900,
                              "detected_at": "2026-12-01T10:00:00Z", "reference": "https://nvd.nist.gov/"}}


def test_normalise():
    r = vulns.normalise(doc("001", "srv-db", "cve-2024-3094", "Critical", "xz-utils", 10.0), NOW)
    assert r["cve"] == "CVE-2024-3094" and r["severity"] == "critical" and r["score"] == 10.0
    assert r["host"] == "srv-db" and len(r["description"]) == 500 and r["detected_at"].year == 2026
    assert vulns.normalise(doc("001", "h", "not a cve", "High", "p"), NOW) is None
    assert vulns.normalise({"vulnerability": {"id": "CVE-2024-1"}}, NOW) is None
    assert vulns.normalise(doc("001", "h", "CVE-2024-12345", "Untriaged", "p"), NOW)["severity"] == "medium"


class FakeClient:
    def __init__(self, pages, status=200):
        self.pages, self.status, self.calls = list(pages), status, []

    def request(self, method, path, headers, body):
        self.calls.append((method, path))
        if method == "DELETE":
            return 200, {}
        if self.status != 200:
            return self.status, {}
        hits = self.pages.pop(0) if self.pages else []
        return 200, {"_scroll_id": "s1", "hits": {"hits": [{"_source": h} for h in hits]}}


def test_read_wazuh_pages_and_permission(monkeypatch):
    monkeypatch.setattr(vulns, "PAGE", 2)
    c = FakeClient([[doc("1", "a", "CVE-2024-0001", "High", "p"), doc("2", "b", "CVE-2024-0002", "Low", "q")],
                    [doc("3", "c", "CVE-2024-0003", "Medium", "r")]])
    rows = vulns.read_wazuh(c, "Basic x", NOW)
    assert [r["cve"] for r in rows] == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    assert c.calls[0][1].startswith("/wazuh-states-vulnerabilities-*/_search") and c.calls[1][1] == "/_search/scroll"
    assert c.calls[-1][0] == "DELETE"
    with pytest.raises(PermissionError, match="read"):
        vulns.read_wazuh(FakeClient([], status=403), "Basic x", NOW)


KEV = {"vulnerabilities": [
    {"cveID": "CVE-2024-3094", "dateAdded": "2024-04-01", "dueDate": "2024-04-22", "knownRansomwareCampaignUse": "Known",
     "vendorProject": "Tukaani", "product": "xz", "vulnerabilityName": "XZ backdoor"},
    {"cveID": "bad", "dateAdded": "2024-04-01"}]}


def seed(db):
    feeds.store_kev(db, "cisa_kev", KEV)
    feeds.store_kev(db, "cisa_kev", KEV)  # upsert, no duplicate
    rows = [vulns.normalise(d, NOW) for d in (
        doc("001", "srv-db", "CVE-2024-3094", "High", "xz-utils", 8.0),
        doc("002", "srv-web", "CVE-2024-3094", "Critical", "xz-utils", 10.0),
        doc("002", "srv-web", "CVE-2025-1111", "Critical", "openssl", 9.8),
        doc("002", "srv-web", "CVE-2025-2222", "Low", "curl", 2.0),
        doc("002", "srv-web", "CVE-2025-2222", "Low", "curl", 2.0))]
    assert vulns.replace(db, "wazuh", rows) == 4
    assert vulns.replace(db, "wazuh", rows) == 4  # replaces, never accumulates
    assert db.query(Kev).count() == 1 and db.query(Vulnerability).count() == 4
    assert db.get(FeedStatus, vulns.SOURCE).items_total == 4 and not vulns.due(db)


def test_summary_findings_and_export(db, client, login_as):
    seed(db)
    login_as(["soc_analyst"])
    d = client.get("/api/v1/vulnerabilities/summary").json()
    assert d["tiles"]["cves"] == 3 and d["tiles"]["exploited"] == 1 and d["tiles"]["ransomware"] == 1
    assert d["tiles"]["critical"] == 2 and d["tiles"]["hosts_affected"] == 2 and d["tiles"]["findings"] == 4
    first = d["cves"][0]
    assert first["cve"] == "CVE-2024-3094" and first["exploited"] and first["severity"] == "critical" and first["hosts"] == 2
    assert d["hosts"][0]["host"] == "srv-web" and d["hosts"][0]["exploited"] == 1 and d["hosts"][0]["critical"] == 2
    c = client.get("/api/v1/vulnerabilities/cve/cve-2024-3094").json()
    assert c["kev"]["name"] == "XZ backdoor" and {h["host"] for h in c["hosts"]} == {"srv-db", "srv-web"}
    assert client.get("/api/v1/vulnerabilities/cve/CVE-2020-0001").status_code == 404
    h = client.get("/api/v1/vulnerabilities/host/srv-web").json()
    assert [r["cve"] for r in h["rows"]] == ["CVE-2024-3094", "CVE-2025-1111", "CVE-2025-2222"]
    r = client.get("/api/v1/vulnerabilities/export.csv?only=exploited")
    assert r.status_code == 200 and r.text.count("CVE-2024-3094") == 2 and "CVE-2025-1111" not in r.text
    assert db.query(AuditLog).filter(AuditLog.action == "vulnerabilities.export").count() == 1
    f = {x["code"]: x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["code"].startswith("VU-")}
    assert f["VU-01"]["severity"] == "critical" and "ransomware" in f["VU-01"]["title"]
    assert f["VU-02"]["severity"] == "high" and f["VU-02"]["title"].startswith("1 critical")


def test_error_shown_and_permission(db, client, login_as):
    feeds._status(db, vulns.SOURCE, success=False, error="the Wazuh indexer account may not read")
    db.commit()
    login_as(["soc_analyst"])
    d = client.get("/api/v1/vulnerabilities/summary").json()
    assert "may not read" in d["status"]["last_error"] and d["tiles"]["cves"] == 0
