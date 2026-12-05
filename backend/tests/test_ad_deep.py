# ruff: noqa: E501  (test data)
"""AD deep assessment (module 7, on demand): security descriptor parsing, the permission, certificate and exposure
checks, the collector's deep pass against a fake directory, and the administrator-only, MFA-confirmed API."""

import struct
import uuid
from datetime import UTC, datetime

from cybersentinel import ad_deep
from cybersentinel.connectors import ad
from cybersentinel.models import AdAssessment, AdFinding, AuditLog, Integration

from .test_ad import DOM, FakeConn, _next_code, _sid

H = {"X-CS-Request": "1"}
EVERY = "S-1-5-11"          # Authenticated Users
HELPDESK = DOM + "-1200"
SYNC = DOM + "-1300"


def _ace(sid: str, mask: int, otype: str | None = None, allow: bool = True, flags: int = 0) -> bytes:
    s = _sid(sid)
    if otype is None:
        body = struct.pack("<I", mask) + s
        t = 0x00 if allow else 0x01
    else:
        body = struct.pack("<II", mask, ad_deep.OBJECT_TYPE_PRESENT) + uuid.UUID(otype).bytes_le + s
        t = 0x05 if allow else 0x06
    return struct.pack("<BBH", t, flags, 4 + len(body)) + body


def sd(owner: str, *aces: bytes) -> bytes:
    """A self-relative security descriptor: header, owner SID, DACL."""
    o = _sid(owner)
    acl_body = b"".join(aces)
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(acl_body), len(aces), 0) + acl_body
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 0, 0, 20 + len(o)) + o + acl


def test_parse_sd_reads_owner_and_entries():
    b = sd(DOM + "-512", _ace(EVERY, ad_deep.DS_CONTROL_ACCESS, ad_deep.G_GET_CHANGES),
           _ace(HELPDESK, ad_deep.WRITE_DAC), _ace(SYNC, ad_deep.GENERIC_ALL, allow=False, flags=ad_deep.INHERIT_ONLY))
    p = ad_deep.parse_sd(b)
    assert p["owner"] == DOM + "-512"
    assert [(a.allow, a.sid, a.object_type) for a in p["aces"]] == [
        (True, EVERY, ad_deep.G_GET_CHANGES), (True, HELPDESK, None), (False, SYNC, None)]
    assert ad_deep.parse_sd(None) == {"owner": None, "aces": []} and ad_deep.parse_sd(b"\x01") == {"owner": None, "aces": []}
    assert ad_deep.is_admin(DOM + "-512", DOM) and ad_deep.is_admin("S-1-5-18", DOM) and not ad_deep.is_admin(HELPDESK, DOM)
    assert ad_deep.is_low_priv(DOM + "-513", DOM) and not ad_deep.is_low_priv(HELPDESK, DOM)


def _deep() -> dict:
    p = ad_deep.parse_sd
    root = p(sd(DOM + "-512",
                _ace(DOM + "-516", ad_deep.DS_CONTROL_ACCESS, ad_deep.G_GET_CHANGES_ALL),   # domain controllers: expected
                _ace(SYNC, ad_deep.DS_CONTROL_ACCESS, ad_deep.G_GET_CHANGES),
                _ace(SYNC, ad_deep.DS_CONTROL_ACCESS, ad_deep.G_GET_CHANGES_ALL),
                _ace(EVERY, ad_deep.DS_WRITE_PROP, ad_deep.G_GPLINK)))
    holder = p(sd(DOM + "-512", _ace(HELPDESK, ad_deep.GENERIC_ALL)))
    da = p(sd(DOM + "-512", _ace(HELPDESK, ad_deep.DS_WRITE_PROP, ad_deep.G_MEMBER),
              _ace(EVERY, 0x00020094)))                                                   # read only: fine
    gpo = p(sd(HELPDESK, _ace(DOM + "-512", ad_deep.DS_WRITE_PROP)))                        # owned by helpdesk
    tmpl_open = p(sd(DOM + "-512", _ace(DOM + "-513", ad_deep.DS_CONTROL_ACCESS, ad_deep.G_ENROLL)))
    tmpl_write = p(sd(DOM + "-512", _ace(HELPDESK, ad_deep.WRITE_DAC)))
    return {"domain_sid": DOM, "names": {HELPDESK: "helpdesk", SYNC: "svc-sync"},
            "objects": [{"kind": "domain", "dn": "DC=corp,DC=example", "label": "the domain", "sd": root},
                        {"kind": "adminsdholder", "dn": "CN=AdminSDHolder", "label": "AdminSDHolder", "sd": holder},
                        {"kind": "group", "dn": "CN=Domain Admins", "label": "Domain Admins", "sd": da},
                        {"kind": "gpo", "dn": "CN={1}", "label": "GPO Default Domain Policy", "sd": gpo}],
            "templates": [{"name": "WebUser", "published": True, "name_flag": 1, "enroll_flag": 0, "ra_sigs": 0,
                           "ekus": ["1.3.6.1.5.5.7.3.2"], "sd": tmpl_open},
                          {"name": "Approved", "published": True, "name_flag": 1, "enroll_flag": 2, "ra_sigs": 0,
                           "ekus": ["1.3.6.1.5.5.7.3.2"], "sd": tmpl_open},                 # manager approval: fine
                          {"name": "Unpublished", "published": False, "name_flag": 1, "enroll_flag": 0, "ra_sigs": 0,
                           "ekus": [], "sd": tmpl_open},
                          {"name": "Agent", "published": True, "name_flag": 0, "enroll_flag": 0, "ra_sigs": 0,
                           "ekus": [ad_deep.REQUEST_AGENT], "sd": tmpl_open},
                          {"name": "Editable", "published": True, "name_flag": 0, "enroll_flag": 0, "ra_sigs": 0,
                           "ekus": ["1.3.6.1.5.5.7.3.1"], "sd": tmpl_write}],
            "pki_objects": [{"label": "NTAuthCertificates", "dn": "CN=NTAuth", "sd": p(sd(DOM + "-519", _ace(EVERY, ad_deep.WRITE_OWNER)))}],
            "extra": {"dsheuristics": "0000002", "prewin2000": ["CN=S-1-5-7,CN=ForeignSecurityPrincipals,DC=corp"],
                      "userpassword": [("legacy", "CN=legacy,DC=corp")], "dnsadmins": ["CN=bob,CN=Users,DC=corp"],
                      "Schema Admins": [], "Enterprise Admins": ["CN=Administrator,CN=Users,DC=corp"],
                      "spns": [("svc-a", ["http/web"]), ("svc-b", ["HTTP/web"]), ("svc-c", ["cifs/x"])]}}


def test_deep_checks():
    by = {f.check_id: f for f in ad_deep.run(_deep())}
    names = lambda cid: {o["name"] for o in by[cid].objects}   # noqa: E731
    assert names("dcsync_rights") == {"svc-sync"}                                  # DCs are expected; one right is not enough
    assert by["domain_root_control"].severity == "critical"                        # every user can link GPOs
    assert names("domain_root_control") == {"Authenticated Users (every user)"}
    assert names("adminsdholder_control") == {"helpdesk"}
    assert names("privileged_group_control") == {"helpdesk"}
    assert by["privileged_group_control"].objects[0]["info"] == "change membership on Domain Admins"
    assert names("key_object_owner") == {"helpdesk"} and "gpo_control" not in by   # Domain Admins editing: expected
    assert names("adcs_esc1") == {"WebUser"} and names("adcs_esc3") == {"Agent"} and names("adcs_esc4") == {"Editable"}
    assert "adcs_esc2" not in by                                                    # the open no-EKU template is unpublished
    assert by["adcs_object_control"].severity == "critical"
    assert {"anonymous_ldap", "prewin2000_anonymous", "userpassword_attribute", "dnsadmins_members",
            "permanent_forest_admins"} <= set(by)
    assert names("duplicate_spn") == {"http/web"}
    assert {f.category for f in by.values()} <= set(ad_deep.DEEP_CATEGORIES)
    assert list(by)[0] in {k for k, f in by.items() if f.severity == "critical"}   # most severe first
    clean = ad_deep.run({"domain_sid": DOM, "objects": [{"kind": "domain", "dn": "DC=x", "label": "the domain",
                                                         "sd": ad_deep.parse_sd(sd(DOM + "-512", _ace(DOM + "-512", ad_deep.GENERIC_ALL)))}]})
    assert clean == []


class DeepConn(FakeConn):
    """The fake directory, plus security descriptors and the Certificate Services container."""

    def paged_search(self, base, flt, search_scope=None, attributes=None, paged_size=None, generator=True, controls=None):
        self.searches.append((base, flt, tuple(attributes or ())))
        e = lambda dn, **raw: {"type": "searchResEntry", "dn": dn, "raw_attributes": raw}   # noqa: E731
        cfg = "CN=Configuration,DC=corp,DC=example"
        if "nTSecurityDescriptor" in (attributes or []):
            assert controls, "security descriptors are read with the owner+DACL control"
            if base == "DC=corp,DC=example" and flt == "(objectClass=*)":
                return iter([e(base, nTSecurityDescriptor=[sd(DOM + "-512", _ace(SYNC, ad_deep.DS_CONTROL_ACCESS))])])
            if base.startswith("CN=AdminSDHolder"):
                return iter([e(base, nTSecurityDescriptor=[sd(DOM + "-512", _ace(HELPDESK, ad_deep.GENERIC_ALL))])])
            if flt == "(objectClass=pKICertificateTemplate)":
                return iter([e(f"CN=WebUser,CN=Certificate Templates,{cfg}", cn=[b"WebUser"],
                               **{"msPKI-Certificate-Name-Flag": [b"1"], "msPKI-Enrollment-Flag": [b"0"],
                                  "pKIExtendedKeyUsage": [b"1.3.6.1.5.5.7.3.2"],
                                  "nTSecurityDescriptor": [sd(DOM + "-512", _ace(DOM + "-513", ad_deep.DS_CONTROL_ACCESS, ad_deep.G_ENROLL))]})])
            if flt == "(objectClass=pKIEnrollmentService)":
                return iter([e(f"CN=CA1,CN=Enrollment Services,{cfg}", cn=[b"CA1"], certificateTemplates=[b"WebUser"],
                               nTSecurityDescriptor=[sd(DOM + "-512")])])
            return iter([])
        if flt == f"(objectSid={SYNC})":
            return iter([e("CN=svc-sync,DC=corp,DC=example", sAMAccountName=[b"svc-sync"])])
        return super().paged_search(base, flt, search_scope, attributes, paged_size, generator)


def _setup(db):
    db.add(Integration(name="active_directory", enabled=True, settings={"dcs": "172.16.30.20", "domain": "corp.example"},
                       secret_fields=["bind_user", "bind_password"]))
    db.commit()


def test_deep_run_and_api(client, login_as, db, monkeypatch):
    _setup(db)
    login_as(["soc_analyst"])
    assert client.post("/api/v1/ad/deep", headers=H, json={"code": "123456"}).status_code == 403   # administrators only
    assert client.get("/api/v1/ad/deep/scope").status_code == 403
    admin = login_as(["platform_admin"])
    scope = client.get("/api/v1/ad/deep/scope").json()
    assert scope["dcs"] == "172.16.30.20" and scope["covers"] and any("Read-only" in s for s in scope["safety"])
    r = client.post("/api/v1/ad/deep", headers=H, json={"code": "000000"})
    assert r.status_code == 401
    assert db.query(AuditLog).filter(AuditLog.action == "ad.deep_assessment_requested", AuditLog.outcome == "failure").count() == 1
    r = client.post("/api/v1/ad/deep", headers=H, json={"code": _next_code(db, admin)})
    assert r.status_code == 202 and r.json()["kind"] == "deep"
    assert client.post("/api/v1/ad/deep", headers=H, json={"code": _next_code(db, admin)}).status_code == 409   # one at a time
    assert ad.next_assessment(db, {"interval_hours": 24}).kind == "deep"       # the collector picks up the deep run as is

    a = db.get(AdAssessment, r.json()["id"])
    fake = DeepConn()
    monkeypatch.setattr(ad, "connect", lambda dcs, proto, creds, timeout=10: (fake, dcs[0]))
    a = ad.run_assessment(db, a, {"dcs": ["172.16.30.20"], "domain": "corp.example", "protocol": "ldaps",
                                  "interval_hours": 24, "stale_days": 90}, {"bind_user": "u@corp", "bind_password": "x"})
    assert a.status == "done" and a.counts["deep"]["critical"] >= 2
    assert not {x.lower() for s in fake.searches for x in s[2]} & ad.FORBIDDEN
    checks = {f.check_id for f in db.query(AdFinding).filter(AdFinding.assessment_id == a.id)}
    assert {"dcsync_rights", "adminsdholder_control", "adcs_esc1", "kerberoastable"} <= checks

    s = client.get("/api/v1/ad/summary").json()
    assert s["deep"]["id"] == a.id and s["latest"]["id"] == a.id
    assert {f["check_id"] for f in s["deep_findings"]} >= {"dcsync_rights", "adcs_esc1"}
    assert not {f["category"] for f in s["findings"]} & set(ad_deep.DEEP_CATEGORIES)
    dcsync = next(f for f in s["deep_findings"] if f["check_id"] == "dcsync_rights")
    assert dcsync["objects"][0]["name"] == "svc-sync"
    ok = db.query(AuditLog).filter(AuditLog.action == "ad.deep_assessment_requested", AuditLog.outcome == "success").one()
    assert ok.details["mfa"] is True and ok.details["scope"]
    assert datetime.now(UTC) >= a.finished_at


def test_deep_needs_sign_in(client):
    assert client.post("/api/v1/ad/deep", headers=H, json={"code": "000000"}).status_code == 401
