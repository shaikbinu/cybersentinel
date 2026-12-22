# ruff: noqa: E501  (test data)
"""Veeam connector: sign-in, read-only requests, repositories joined with their state, immutability per repository
type, the Integrations card and firewall set, the Backup Security page and the BK-07 / BK-08 findings."""

import io
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import backup, egress
from cybersentinel.connectors import lan, veeam
from cybersentinel.models import ConnectorStatus, Integration

REPOS = [
    {"id": "r1", "name": "Main", "type": "WinLocal", "hostId": "h1", "repository": {"path": "E:\\Backups", "maxTaskCount": 4}},
    {"id": "r2", "name": "Vault", "type": "LinuxHardened", "hostId": "h2", "repository": {"path": "/mnt/vault", "makeRecentBackupsImmutableDays": 14}},
    {"id": "r3", "name": "Offsite", "type": "S3Compatible", "bucket": {"bucketName": "veeam", "immutability": {"isEnabled": True, "daysCount": 30}}},
    {"id": "r4", "name": "Cloud copy", "type": "AzureBlob", "container": {"containerName": "c", "immutability": {"isEnabled": False, "daysCount": 30}}},
    {"id": "r5", "name": "Dedupe", "type": "DDBoost"},
    {"id": "r6", "name": "SOBR", "type": "ExtendableRepository"},
]
STATES = [
    {"id": "r1", "name": "Main", "type": "WinLocal", "hostName": "VEEAM01", "path": "E:\\Backups", "capacityGB": 2048, "freeGB": 81.92, "usedSpaceGB": 1966, "isOnline": True},
    {"id": "r2", "name": "Vault", "type": "LinuxHardened", "hostName": "vault01", "path": "/mnt/vault", "capacityGB": 4096, "freeGB": 2048, "isOnline": True},
    {"id": "r3", "name": "Offsite", "type": "S3Compatible", "capacityGB": 0, "freeGB": 0, "isOnline": True},
    {"id": "r5", "name": "Dedupe", "type": "DDBoost", "capacityGB": 100, "freeGB": 50, "isOnline": False},
]
SOBR = [{"id": "s1", "name": "SOBR", "performanceTier": {"performanceExtents": [{"id": "r1", "name": "Main", "status": "Normal"}]},
         "capacityTier": {"isEnabled": True, "extents": [{"id": "r3"}]}, "archiveTier": {"isEnabled": False, "extentId": None}}]


class FakeVeeam:
    """A Veeam REST API (and a record of what was asked)."""

    def __init__(self, admin=False, known=("1.2-rev1",), repos=None, states=None):
        self.admin, self.known, self.calls, self.logins = admin, known, [], 0
        self.repos, self.states, self.expired = REPOS if repos is None else repos, STATES if states is None else states, False

    def form(self, path, headers, fields):
        self.calls.append(("POST", path))
        if path == "/api/oauth2/logout":
            return 200, {}
        assert path == "/api/oauth2/token" and fields["grant_type"] == "password"
        if headers["x-api-version"] not in self.known:
            return 400, {"errorCode": "BadRequest", "message": "API version is not supported"}
        if fields["password"] != "right":
            return 401, {"errorCode": "AccessDenied", "message": "Authentication failed"}
        self.logins += 1
        return 200, {"access_token": f"t{self.logins}", "token_type": "bearer", "expires_in": 900}

    def request(self, method, path, headers, body=None):
        assert method == "GET" and body is None                              # read-only
        self.calls.append((method, path))
        if self.expired or headers["Authorization"] != f"Bearer t{self.logins}":
            self.expired = False
            return 401, {"message": "token expired"}
        assert headers["x-api-version"] in self.known
        url = urllib.parse.urlsplit(path)
        q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == veeam.SERVER_INFO:
            return (200, {"name": "VEEAM01", "buildVersion": "12.3.2.4165"}) if self.admin else (403, {"message": "Forbidden"})
        rows = {veeam.REPOSITORIES: self.repos, veeam.STATES: self.states, veeam.SCALE_OUT: SOBR}[url.path]
        part = rows[int(q["skip"]):int(q["skip"]) + int(q["limit"])]
        return 200, {"data": part, "pagination": {"total": len(rows), "count": len(part), "skip": int(q["skip"]), "limit": int(q["limit"])}}


def _setup(db, address="172.16.60.100", enabled=True):
    r = db.get(Integration, "veeam") or Integration(name="veeam")
    r.enabled, r.secret_fields = enabled, ["password", "username"]
    r.settings = {"address": address, "firewall_targets": [list(x) for x in lan.parse_targets(address, 9419)]}
    db.add(r)
    db.commit()


CREDS = {"username": "svc-cybersentinel", "password": "right"}


def test_immutability_per_repository_type():
    assert veeam.immutability(REPOS[0]) == (False, None)                     # a Windows disk cannot be immutable
    assert veeam.immutability(REPOS[1]) == (True, 14)
    assert veeam.immutability(REPOS[2]) == (True, 30)
    assert veeam.immutability(REPOS[3]) == (False, None)                     # offered, switched off
    assert veeam.immutability(REPOS[4]) == (None, None)                      # Veeam does not say
    assert veeam.immutability({"type": "LinuxHardened", "repository": {}}) == (True, None)
    assert veeam.immutability({"type": "LinuxLocal", "repository": {"makeRecentBackupsImmutableDays": 0}}) == (False, None)
    assert veeam.immutability({"type": "AmazonS3", "name": "immutability test", "bucket": {}}) == (None, None)
    assert veeam.type_label("HPStoreOnceIntegration") == "HPE StoreOnce" and veeam.type_label("SomeNewKind") == "Some New Kind"


def test_poll_signs_in_once_and_only_reads(db, monkeypatch):
    _setup(db)
    srv = FakeVeeam(known=("1.2-rev0",))                                     # Veeam 12.3.0: the newest version is refused first
    monkeypatch.setattr(veeam, "client", lambda ip, port, creds, timeout=30: srv)
    veeam._token.clear()
    d = veeam.poll(db, CREDS)
    assert d["address"] == "172.16.60.100:9419" and d["api_version"] == "1.2-rev0" and d["server"] is None and d["skipped"] == []
    rows = {r["name"]: r for r in d["repositories"]}
    assert set(rows) == {"Main", "Vault", "Offsite", "Cloud copy", "Dedupe"}  # the scale-out repository itself is not a row
    assert rows["Main"] == {"name": "Main", "type": "Windows", "host": "VEEAM01", "path": "E:\\Backups", "capacity_gb": 2048.0,
                            "free_gb": 81.9, "immutable": False, "immutable_days": None, "online": True, "member_of": "SOBR"}
    assert rows["Offsite"]["capacity_gb"] is None and rows["Offsite"]["immutable"] and rows["Offsite"]["member_of"] == "SOBR"
    assert rows["Cloud copy"]["online"] is None and rows["Dedupe"]["online"] is False and rows["Vault"]["member_of"] is None
    assert {m for m, _ in srv.calls} == {"POST", "GET"}
    assert {p for m, p in srv.calls if m == "POST"} == {"/api/oauth2/token"}
    veeam.poll(db, CREDS)
    assert srv.logins == 1                                                    # the session is reused
    srv.expired = True
    assert len(veeam.poll(db, CREDS)["repositories"]) == 5 and srv.logins == 2  # ended early: one new sign-in
    veeam._token.clear()


def test_paging_and_refused_password(db, monkeypatch):
    _setup(db)
    many = [{"id": f"m{i}", "name": f"Repo {i:03}", "type": "WinLocal"} for i in range(450)]
    srv = FakeVeeam(admin=True, repos=many, states=[])
    monkeypatch.setattr(veeam, "client", lambda ip, port, creds, timeout=30: srv)
    veeam._token.clear()
    d = veeam.poll(db, CREDS)
    assert len(d["repositories"]) == 450 and d["server"] == {"name": "VEEAM01", "version": "12.3.2.4165"}
    assert d["repositories"][0]["capacity_gb"] is None
    veeam._token.clear()
    with pytest.raises(PermissionError, match="service account"):
        veeam.poll(db, {**CREDS, "password": "wrong"})
    with pytest.raises(PermissionError):
        veeam.poll(db, {"username": "svc-cybersentinel"})
    with pytest.raises(RuntimeError, match="none of the REST API versions"):
        veeam.sign_in(FakeVeeam(known=()), "u", "right")
    db.get(Integration, "veeam").settings = {"address": "172.16.60.100", "firewall_targets": []}
    db.commit()
    with pytest.raises(RuntimeError, match="firewall"):
        veeam.poll(db, CREDS)


def test_card_and_firewall_set(client, login_as, db, monkeypatch):
    _setup(db, "172.16.60.100:9443")
    login_as(["platform_admin"])
    cards = {c["name"]: c for c in client.get("/api/v1/integrations").json()["integrations"]}
    card = cards["veeam"]
    assert card["available"] and any(f["key"] == "password" and f["secret"] for f in card["fields"])
    t = lan.TARGETS["veeam"]
    assert (t.set_name, t.default_port, t.max, t.conn_ip) == ("veeam_targets", 9419, 1, "172.31.10.25")
    assert len({x.conn_ip for x in lan.TARGETS.values()}) == len(lan.TARGETS)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert egress.main(["lan-targets", "veeam"]) == 0
    monkeypatch.undo()
    assert out.getvalue().split("\n")[0] == "172.16.60.100 9443"
    assert lan.parse_targets("172.16.60.100", t.default_port) == [("172.16.60.100", 9419)]


def _status(db, rows, age=timedelta(minutes=3)):
    now = datetime.now(UTC)
    st = db.get(ConnectorStatus, "veeam") or ConnectorStatus(name="veeam")
    st.last_success, st.last_attempt, st.last_error = now - age, now - age, None
    st.detail = {"server": None, "api_version": "1.2-rev1", "skipped": [], "repositories": rows}
    db.add(st)
    db.commit()
    return now


def test_page_and_findings(client, login_as, db):
    login_as(["soc_analyst"])
    rep = client.get("/api/v1/backup/summary").json()["repositories"]
    assert rep["set_up"] is False and rep["rows"] == [] and backup.findings(db) == []
    _setup(db)
    rows = veeam.build(REPOS[:2], STATES[:2], [])
    now = _status(db, rows)
    rep = client.get("/api/v1/backup/summary").json()["repositories"]
    assert rep["set_up"] and rep["enabled"] and rep["fresh"]
    assert [(r["name"], r["free_percent"], r["immutable"]) for r in rep["rows"]] == [("Main", 4.0, False), ("Vault", 50.0, True)]
    found = backup.findings(db, now)
    assert [f["code"] for f in found] == ["BK-07"] and found[0]["severity"] == "high" and "Main (4% free)" in found[0]["title"]

    _status(db, veeam.build(REPOS[:1], [{**STATES[0], "freeGB": 150}], []))    # 7% free, and nothing immutable
    by = {f["code"]: f for f in backup.findings(db, now)}
    assert set(by) == {"BK-07", "BK-08"} and by["BK-07"]["severity"] == "medium" and by["BK-08"]["link"] == "/backup"

    _status(db, veeam.build(REPOS[4:5], [{**STATES[3], "freeGB": 90}], []))    # immutability not reported: no claim made
    assert backup.findings(db, now) == []
    _status(db, rows, age=timedelta(hours=7))                                   # old data is shown, but raises nothing
    assert backup.findings(db, now) == [] and client.get("/api/v1/backup/summary").json()["repositories"]["fresh"] is False
    _status(db, rows)
    _setup(db, enabled=False)                                                   # switched off: no findings
    assert backup.findings(db, now) == []
