# ruff: noqa: E501  (test data)
"""Active Directory assessment (module 7): the checks, attribute decoding, the read-only collector against a fake
directory, the Integrations card and the /ad API."""

import struct
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import ad_checks, integrations
from cybersentinel.connectors import ad
from cybersentinel.models import AdAssessment, AdFinding, AuditLog, Integration
from cybersentinel.routers import integrations as ig_router

H = {"X-CS-Request": "1"}
NOW = datetime(2026, 12, 5, tzinfo=UTC)
DOM = "S-1-5-21-1-2-3"


def _ft(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10_000_000)


def _sid(s: str) -> bytes:
    parts = s.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + struct.pack("<" + "I" * len(subs), *subs)


def _user(name, uac=0x200, *, rid=1100, last=NOW, pwd=NOW, **kw):
    return {"name": name, "dn": f"CN={name},CN=Users,DC=corp,DC=example", "uac": uac, "pwd_last_set": pwd,
            "last_logon": last, "admin_count": 0, "spns": [], "rid": rid, "sid_history": False,
            "created": NOW - timedelta(days=900), "delegate_to": [], **kw}


def _computer(name, os="Windows 11 Enterprise", uac=0x1000, **kw):
    return {"name": name, "dn": f"CN={name},CN=Computers,DC=corp,DC=example", "uac": uac, "os": os,
            "last_logon": NOW, "primary_group": 515, "delegate_to": [], "rbcd": False, "laps": True, **kw}


def _domain() -> dict:
    users = [
        _user("Administrator", rid=500, pwd=NOW - timedelta(days=2000)),
        _user("krbtgt", 0x202, rid=502, pwd=NOW - timedelta(days=1500)),
        _user("Guest", 0x200, rid=501),
        _user("alice.admin", last=NOW - timedelta(days=200), uac=0x200 | ad_checks.DONT_EXPIRE),
        _user("svc-sql", spns=["MSSQLSvc/sql1.corp.example:1433"], pwd=NOW - timedelta(days=800)),
        _user("svc-backup", spns=["backup/srv"], uac=0x200),
        _user("bob", uac=0x200 | ad_checks.NO_PREAUTH),
        _user("old.user", last=NOW - timedelta(days=400)),
        _user("legacy", uac=0x200 | ad_checks.PASSWD_NOTREQD | ad_checks.REVERSIBLE),
        _user("disabled", uac=0x202 | ad_checks.NO_PREAUTH, last=None),
    ]
    priv = {"Domain Admins": [users[0]["dn"], users[3]["dn"], users[5]["dn"]], "Administrators": [users[0]["dn"]]}
    return {
        "domain": {"min_pwd_length": 7, "lockout_threshold": 0, "pwd_properties": 1, "pwd_history": 24,
                   "machine_quota": 10, "level": 6},
        "users": users,
        "computers": [_computer("DC1", os="Windows Server 2022", uac=0x2000 | ad_checks.UNCONSTRAINED,
                                primary_group=516),
                      _computer("APP1", uac=0x1000 | ad_checks.UNCONSTRAINED, laps=False),
                      _computer("OLD1", os="Windows Server 2012 R2 Standard", laps=False),
                      _computer("WS1")],
        "privileged": priv, "protected_users": [], "trusts": [{"name": "partner.example", "direction": 3,
                                                               "attributes": 0, "type": "external"}],
        "recycle_bin": False,
    }


def test_checks_find_the_classic_weaknesses():
    findings = ad_checks.run(_domain(), now=NOW)
    by = {f.check_id: f for f in findings}
    names = lambda cid: {o["name"] for o in by[cid].objects}   # noqa: E731
    assert names("privileged_kerberoastable") == {"svc-backup"}            # SPN + Domain Admins
    assert names("kerberoastable") == {"svc-sql"}
    assert names("asrep_roastable") == {"bob"}                             # disabled accounts are skipped
    assert names("unconstrained_delegation") == {"APP1"}                   # domain controllers are expected
    assert names("privileged_inactive") == {"alice.admin"}
    assert names("password_not_required") == {"legacy"} and names("reversible_encryption") == {"legacy"}
    assert "krbtgt_password_age" in by and "guest_enabled" in by and "builtin_admin_password" in by
    assert names("unsupported_os") == {"OLD1"} and by["laps_missing"].count == 2
    assert {o["name"] for o in by["password_policy"].objects} == {"Minimum password length", "Account lockout"}
    assert by["password_policy"].severity == "high"
    assert {"machine_account_quota", "functional_level", "recycle_bin", "trust_sid_filtering"} <= set(by)
    assert findings[0].severity == "critical"                              # most severe first
    assert 0 <= ad_checks.score(findings) < 50
    clean = {"domain": {"min_pwd_length": 14, "lockout_threshold": 5, "pwd_properties": 1, "pwd_history": 24,
                        "machine_quota": 0, "level": 7}, "users": [_user("a")], "computers": [_computer("WS1")],
             "privileged": {}, "protected_users": [], "trusts": [], "recycle_bin": True}
    found = ad_checks.run(clean, now=NOW)
    assert [f.check_id for f in found] == ["privileged_members"] and ad_checks.score(found) == 100


def test_counts_are_real_when_the_object_list_is_capped():
    data = {"domain": {}, "users": [_user(f"u{i}", last=NOW - timedelta(days=400)) for i in range(ad_checks.MAX_OBJECTS + 37)],
            "computers": [], "privileged": {}, "protected_users": [], "trusts": []}
    stale = next(f for f in ad_checks.run(data, now=NOW) if f.check_id == "stale_users")
    assert stale.count == ad_checks.MAX_OBJECTS + 37 and len(stale.objects) == ad_checks.MAX_OBJECTS


def test_attribute_decoding():
    assert ad.filetime(0) is None and ad.filetime(0x7FFFFFFFFFFFFFFF) is None
    assert ad.filetime(_ft(NOW)) == NOW
    assert ad.sid_str(_sid(DOM + "-512")) == DOM + "-512"
    assert ad.gentime("20240131120000.0Z") == datetime(2024, 1, 31, 12, tzinfo=UTC)
    u = ad.normalise_user({"sAMAccountName": [b"svc"], "distinguishedName": [b"CN=svc,DC=corp,DC=example"],
                           "userAccountControl": [b"66048"], "pwdLastSet": [str(_ft(NOW)).encode()],
                           "objectSid": [_sid(DOM + "-1105")], "servicePrincipalName": [b"http/web"],
                           "whenCreated": [b"20200101000000.0Z"]})
    assert u["rid"] == 1105 and u["uac"] == 66048 and u["spns"] == ["http/web"] and u["pwd_last_set"] == NOW
    assert u["last_logon"] is None and u["sid_history"] is False
    c = ad.normalise_computer({"sAMAccountName": [b"WS1$"], "msLAPS-PasswordExpirationTime": [b"1"]})
    assert c["name"] == "WS1" and c["laps"] is True
    assert ad.parse_dcs("172.16.30.20, 172.16.30.40 172.16.30.20") == ["172.16.30.20", "172.16.30.40"]
    with pytest.raises(ValueError):
        ad.parse_dcs("dc1.corp.example")
    assert ad.dn_of_domain("corp.example") == "DC=corp,DC=example"


class FakeConn:
    """A directory that answers the collector's searches, and records them."""

    def __init__(self):
        self.searches: list[tuple] = []
        self.result = {"result": 0}
        self.extend = type("E", (), {})()
        self.extend.standard = type("S", (), {"paged_search": self.paged_search, "who_am_i": lambda s=None: "u:CORP\\svc"})()
        self.unbound = False

    def unbind(self):
        self.unbound = True

    def paged_search(self, base, flt, search_scope=None, attributes=None, paged_size=None, generator=True):
        self.searches.append((base, flt, tuple(attributes or ())))
        e = lambda dn, **raw: {"type": "searchResEntry", "dn": dn, "raw_attributes": raw}   # noqa: E731
        if base == "" and flt == "(objectClass=*)":
            return iter([e("", defaultNamingContext=[b"DC=corp,DC=example"],
                           configurationNamingContext=[b"CN=Configuration,DC=corp,DC=example"])])
        if flt == "(objectClass=domainDNS)":
            return iter([e("DC=corp,DC=example", minPwdLength=[b"8"], lockoutThreshold=[b"0"], pwdProperties=[b"1"],
                           pwdHistoryLength=[b"24"], **{"ms-DS-MachineAccountQuota": [b"10"],
                                                        "msDS-Behavior-Version": [b"7"]},
                           objectSid=[_sid(DOM)])])
        if flt.startswith("(&(objectCategory=person)(objectClass=user))"):
            return iter([e("CN=Administrator,CN=Users,DC=corp,DC=example", sAMAccountName=[b"Administrator"],
                           distinguishedName=[b"CN=Administrator,CN=Users,DC=corp,DC=example"],
                           userAccountControl=[b"66048"], objectSid=[_sid(DOM + "-500")],
                           lastLogonTimestamp=[str(_ft(datetime.now(UTC))).encode()]),
                         e("CN=svc,CN=Users,DC=corp,DC=example", sAMAccountName=[b"svc"],
                           distinguishedName=[b"CN=svc,CN=Users,DC=corp,DC=example"], userAccountControl=[b"512"],
                           servicePrincipalName=[b"http/web"], objectSid=[_sid(DOM + "-1105")],
                           lastLogonTimestamp=[str(_ft(datetime.now(UTC))).encode()])])
        if flt == "(objectCategory=computer)":
            return iter([e("CN=WS1,DC=corp,DC=example", sAMAccountName=[b"WS1$"], userAccountControl=[b"4096"],
                           distinguishedName=[b"CN=WS1,DC=corp,DC=example"], operatingSystem=[b"Windows 11"])])
        if flt == f"(objectSid={DOM}-512)":
            return iter([e("CN=Domain Admins,CN=Users,DC=corp,DC=example")])
        if "memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins" in flt:
            return iter([e("CN=Administrator,CN=Users,DC=corp,DC=example")])
        if base.startswith("CN=Recycle Bin Feature"):
            return iter([e(base, **{"msDS-EnabledFeatureBL": [b"CN=NTDS Settings"]})])
        return iter([])


def test_collector_reads_only_and_stores_an_assessment(client, login_as, db, monkeypatch):
    fake = FakeConn()
    monkeypatch.setattr(ad, "connect", lambda dcs, proto, creds, timeout=10: (fake, dcs[0]))
    a = AdAssessment(status="requested", trigger="user", requested_by="t", requested_at=datetime.now(UTC))
    db.add(a)
    db.commit()
    cfg = {"dcs": ["172.16.30.20"], "domain": "corp.example", "protocol": "ldaps", "interval_hours": 24,
           "stale_days": 90}
    a = ad.run_assessment(db, a, cfg, {"bind_user": "svc@corp.example", "bind_password": "x"})
    assert a.status == "done" and a.dc == "172.16.30.20" and fake.unbound
    assert a.counts["users"] == 2 and a.counts["computers"] == 1 and a.counts["privileged"] == 1
    read = {x.lower() for s in fake.searches for x in s[2]}
    assert not read & ad.FORBIDDEN                                   # never hashes, descriptions or LAPS passwords
    checks = {f.check_id for f in db.query(AdFinding).filter(AdFinding.assessment_id == a.id)}
    assert "kerberoastable" in checks and "machine_account_quota" in checks and "recycle_bin" not in checks
    with pytest.raises(ad.ADError):
        list(ad._search(fake, "DC=corp,DC=example", "(objectClass=user)", ["unicodePwd"]))
    # wrong domain name: refused, nothing stored
    b = AdAssessment(status="requested", trigger="user", requested_by="t", requested_at=datetime.now(UTC))
    db.add(b)
    db.commit()
    with pytest.raises(ad.ADError):
        ad.run_assessment(db, b, {**cfg, "domain": "other.example"}, {"bind_user": "u@x", "bind_password": "x"})
    assert b.status == "failed" and "other" in b.error

    login_as(["customer_viewer"])
    s = client.get("/api/v1/ad/summary").json()
    assert s["latest"]["id"] == a.id and s["latest"]["score"] == a.score
    assert any(f["check_id"] == "kerberoastable" and f["objects"][0]["name"] == "svc" for f in s["findings"])
    assert s["last_run"]["status"] == "failed"
    assert client.post("/api/v1/ad/assessments", headers=H).status_code == 403      # viewers only read
    assert client.get(f"/api/v1/ad/assessments/{a.id}").json()["findings"]


def test_ldap_connection_is_read_only_and_pinned(monkeypatch):
    import ldap3
    made = {}

    class Conn:
        def __init__(self, server, **kw):
            made.update(kw, port=server.port, ssl=server.ssl)
            self.socket = type("Sock", (), {"getpeercert": lambda s, binary_form=True: b"cert"})()
            self.result = {}

        def open(self, read_server_info=True):
            pass

        def start_tls(self, read_server_info=True):
            made["starttls"] = True
            return True

        def bind(self):
            made["bound"] = True
            return True

        def unbind(self):
            pass
    monkeypatch.setattr(ldap3, "Connection", Conn)
    fp = ad.fingerprint(b"cert")
    with pytest.raises(ad.ADError, match="does not match"):
        ad.connect(["172.16.30.20"], "ldaps", {"bind_user": "u@x", "bind_password": "p"})
    assert "bound" not in made                                       # no password sent to an untrusted DC
    assert made["read_only"] is True and made["port"] == 636 and made["ssl"] is True
    creds = {"bind_user": "u@x", "bind_password": "p", ad.pin_key("172.16.30.40"): fp}
    conn, dc = ad.connect(["172.16.30.20", "172.16.30.40"], "starttls", creds)
    assert dc == "172.16.30.40" and made["bound"] and made["starttls"] and made["port"] == 389   # failover


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(ig_router, "write_kv", write)
    return store


def _next_code(db, user):
    import time

    import pyotp

    from cybersentinel.security import decrypt_totp_secret
    db.refresh(user)
    return pyotp.TOTP(decrypt_totp_secret(user.totp_secret_enc, str(user.id))).at(int(time.time()) + 30)


def test_integrations_card_test_and_trust(client, login_as, db, kv, monkeypatch):
    admin = login_as(["platform_admin"])
    card = next(c for c in client.get("/api/v1/integrations").json()["integrations"] if c["name"] == "active_directory")
    assert {f["key"] for f in card["fields"]} >= {"dcs", "domain", "protocol", "bind_user", "bind_password"}
    put = lambda body, code=None: client.put("/api/v1/integrations/active_directory/settings", headers=H,   # noqa: E731
                                             json={"values": body, **({"code": code} if code else {})})
    r = put({"dcs": "172.16.30.20, 172.16.30.40", "domain": "corp.example"})
    assert r.status_code == 401                                              # network change: fresh MFA code
    assert db.query(AuditLog).filter(AuditLog.action == "integration.ad_dcs_changed",
                                     AuditLog.outcome == "failure").count() == 1
    code = _next_code(db, admin)
    assert put({"dcs": "dc1.corp.example"}, code).status_code == 400
    assert put({"dcs": "8.8.8.8"}, code).status_code == 400                    # private addresses only
    assert put({"dcs": "172.31.10.5"}, code).status_code == 400                # never this server's container networks
    assert put({"dcs": "10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4, 10.0.0.5"}, code).status_code == 400   # at most 4
    r = put({"dcs": "172.16.30.20 172.16.30.40", "domain": "Corp.Example.", "protocol": "ldaps"}, code)
    assert r.status_code == 200 and r.json()["settings"]["dcs"] == "172.16.30.20, 172.16.30.40"
    assert r.json()["settings"]["domain"] == "corp.example"
    assert r.json()["firewall"]["in_sync"] is False and r.json()["firewall"]["ports"] == [389, 636]
    assert put({"dcs": "172.16.30.20"}, code).status_code == 401              # each code works once
    assert put({"domain": "corp.example", "interval_hours": 12}).status_code == 200   # other settings: no code
    # the root host helper reads the list, applies it to the firewall and reports back
    from cybersentinel import egress
    db.expire_all()
    assert ad.wanted_dcs(db) == ["172.16.30.20", "172.16.30.40"]
    assert egress.main(["ad-applied", "172.16.30.20", "172.16.30.40", "8.8.8.8"]) == 0
    db.expire_all()
    assert ad.allowed_dcs(db) == ["172.16.30.20", "172.16.30.40"]
    card = next(c for c in client.get("/api/v1/integrations").json()["integrations"] if c["name"] == "active_directory")
    assert card["firewall"]["in_sync"] is True and "firewall_dcs" not in card["settings"]
    assert db.query(AuditLog).filter(AuditLog.action == "integration.ad_dcs_changed", AuditLog.outcome == "success").count() == 1
    creds = lambda body: client.put("/api/v1/integrations/active_directory/credentials", headers=H,   # noqa: E731
                                    json={"values": body})
    assert creds({"bind_user": "svc cybersentinel"}).status_code == 400
    r = creds({"bind_user": "svc-cybersentinel@corp.example", "bind_password": "Long-Random-Secret-1"})
    assert r.status_code == 200 and "bind_password" not in str(r.json()["settings"])
    assert kv["connectors/active_directory"]["bind_user"] == "svc-cybersentinel@corp.example"

    presented = {ad.pin_key("172.16.30.20"): "c" * 64, ad.pin_key("172.16.30.40"): "d" * 64}
    monkeypatch.setattr(ad, "connection_test", lambda cfg: (False, "Compare the certificate fingerprints",
                                                            {"presented": presented, "pinned_match": False}))
    client.post("/api/v1/integrations/active_directory/test", headers=H)
    on, cfg = ad._control({})
    assert on and cfg["dcs"] == ["172.16.30.20", "172.16.30.40"] and cfg["domain"] == "corp.example"
    r = client.post("/api/v1/integrations/active_directory/trust-certificates", headers=H)
    assert r.status_code == 200 and kv["connectors/active_directory"][ad.pin_key("172.16.30.40")] == "d" * 64

    # run now: audited, one at a time; switched off refuses
    r = client.post("/api/v1/ad/assessments", headers=H)
    assert r.status_code == 202 and r.json()["status"] == "requested"
    assert client.post("/api/v1/ad/assessments", headers=H).status_code == 409
    assert db.query(AuditLog).filter(AuditLog.action == "ad.assessment_requested").count() == 1
    db.expire_all()
    assert ad.next_assessment(db, cfg).trigger == "user"
    client.put("/api/v1/integrations/active_directory/enabled", headers=H, json={"enabled": False})
    db.expire_all()
    assert ad._control({})[0] is False


def test_connection_test_refuses_addresses_the_firewall_blocks(monkeypatch):
    monkeypatch.setattr(ad, "allowed_dcs", lambda: ["172.16.30.20"])
    ok, msg, _ = ad.connection_test({"dcs": ["172.16.30.20", "172.16.30.99"], "protocol": "ldaps", "domain": ""})
    assert not ok and "172.16.30.99" in msg
    monkeypatch.setattr(ad, "_open", lambda dc, proto, t: (FakeConn(), "e" * 64))
    monkeypatch.setattr(ad, "read_kv", lambda path: {})
    ok, msg, extra = ad.connection_test({"dcs": ["172.16.30.20"], "protocol": "ldaps", "domain": "corp.example"})
    assert not ok and extra["presented"] == {ad.pin_key("172.16.30.20"): "e" * 64}
    monkeypatch.setattr(ad, "read_kv", lambda path: {ad.pin_key("172.16.30.20"): "e" * 64, "bind_user": "u@corp",
                                                     "bind_password": "p"})
    monkeypatch.setattr(ad, "connect", lambda dcs, proto, c, timeout=10: (FakeConn(), dcs[0]))
    ok, msg, _ = ad.connection_test({"dcs": ["172.16.30.20"], "protocol": "ldaps", "domain": "corp.example"})
    assert ok and "read-only" in msg


def test_failed_assessment_retries_at_once_after_a_fix(db):
    from cybersentinel import integrations as ig
    r = ig.row(db, "active_directory")
    db.commit()
    a = AdAssessment(status="failed", trigger="schedule", requested_by="system", requested_at=datetime.now(UTC),
                     finished_at=datetime.now(UTC), error="certificate does not match the trusted one")
    db.add(a)
    db.commit()
    assert ad.next_assessment(db, {"interval_hours": 24}) is None                 # nothing changed: wait an hour
    r.test_result = {"ok": True, "message": "Signed in", "at": (datetime.now(UTC) + timedelta(seconds=1)).isoformat()}
    db.commit()
    assert ad.next_assessment(db, {"interval_hours": 24}).trigger == "schedule"   # certificates trusted, test passed


def test_schedule(db):
    cfg = {"interval_hours": 24}
    a = ad.next_assessment(db, cfg)
    assert a.trigger == "schedule"
    a.status, a.finished_at = "done", datetime.now(UTC)
    db.commit()
    assert ad.next_assessment(db, cfg) is None
    a.finished_at = datetime.now(UTC) - timedelta(hours=25)
    db.commit()
    assert ad.next_assessment(db, cfg) is not None
    assert integrations.BY_NAME["active_directory"].available
    assert db.get(Integration, "active_directory") is None


def test_plain_ldap_poc_mode_uses_ntlm_and_never_a_clear_password(client, login_as, db, kv, monkeypatch):
    import ldap3
    assert ad._md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    user, pw = ad.ntlm_credentials("svc@corp.example", "password")
    assert user == "corp.example\\svc" and pw.endswith(":8846f7eaee8fb117ad06bdd830b7586c")   # NT hash, not the password
    made: dict = {}

    class Conn:
        def __init__(self, server, **kw):
            made.update(kw, port=server.port, ssl=server.ssl)
            self.result = {}

        def open(self, read_server_info=True):
            pass

        def bind(self):
            made["user"], made["password"] = self.user, self.password
            self.result = {"result": 8, "description": "strongerAuthRequired"} if made.get("refuse") else {"result": 0}
            return not made.get("refuse")

        def unbind(self):
            pass
    monkeypatch.setattr(ldap3, "Connection", Conn)
    conn, dc = ad.connect(["172.16.30.20"], "ldap", {"bind_user": "svc@corp.example", "bind_password": "password"})
    assert made["authentication"] == ldap3.NTLM and made["port"] == 389 and made["ssl"] is False
    assert made["read_only"] is True and "password" not in made["password"].split(":")
    made["refuse"] = True
    with pytest.raises(ad.ADError, match="requires LDAP signing"):
        ad.connect(["172.16.30.20"], "ldap", {"bind_user": "CORP\\svc", "bind_password": "password"})

    admin = login_as(["platform_admin"])
    r = client.put("/api/v1/integrations/active_directory/settings", headers=H,
                   json={"values": {"dcs": "172.16.30.20, 172.16.30.40", "domain": "corp.example", "protocol": "ldap"},
                         "code": _next_code(db, admin)})
    assert r.status_code == 200
    assert db.query(AuditLog).filter(AuditLog.action == "integration.unencrypted_connection").count() == 1
    assert client.get("/api/v1/ad/summary").json()["config"]["encrypted"] is False
