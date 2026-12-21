# ruff: noqa: E501  (test data)
"""Switches through Wazuh: the ruleset shipped for the Wazuh server, the details read from each syslog line, the
connector naming alerts after the switch, and the Switches page."""

import re
import xml.etree.ElementTree as ET  # noqa: S405  (our own file from the repository)
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cybersentinel import switches
from cybersentinel.connectors import wazuh
from cybersentinel.models import Alert

RULES = Path(__file__).resolve().parents[2] / "deploy" / "switches" / "wazuh" / "cybersentinel_switch_rules.xml"
HW = "Dec 19 2026 10:00:00+04:00 ATH-SW-01 %%01"
CW = "Dec 19 10:00:00 2026 HPE-CORE %%10"
PC = "Dec 19 10:00:00 172.16.40.5 "
CX = "<190>1 2026-12-19T10:00:00+04:00 ATH-CX-01 hpe-restd 1234 - - Event|"

LINES = {
    "hw_login": (HW + "SHELL/5/LOGIN(s)[12]:VTY login from 172.16.30.99.", "119860"),
    "hw_fail": (HW + "SHELL/4/LOGINFAILED(s)[13]:Failed to login. (Ip=203.0.113.9, UserName=admin, Times=3, AccessType=STELNET)", "119861"),
    "hw_cmd": (HW + 'SHELL/5/CMDRECORD(s)[14]:Recorded command information. (Task=vt0, Ip=172.16.30.99, VpnName=, User=netadmin, AuthenticationMethod="Local-user", Command="ip address 10.1.1.1 24")', "119864"),
    "hw_cmd_words": (HW + 'SHELL/5/CMDRECORD(s)[14]:Recorded command information. (Task=vt0, Ip=172.16.30.99, User=netadmin, Command="display mac-address flapping record")', "119864"),
    "hw_cmd_system": ('Dec 21 2026 15:54:15 ATH-CORE-SW %%01SHELL/5/CMDRECORD(s)[48]:Recorded command information. (Task=CMRE, Ip=**, VpnName=, User=_system_, AuthenticationMethod="Null", Command="return")', None),
    "hw_cmd_named_like_system": (HW + 'SHELL/5/CMDRECORD(s)[14]:Recorded command information. (Task=vt0, Ip=172.16.30.99, VpnName=, User=netadmin, AuthenticationMethod="Local-user", Command="local-user _system_ class manage")', "119864"),
    "hw_down": (HW + "IFPDT/4/IF_STATE(l)[15]:Interface GigabitEthernet0/0/12 has turned into DOWN state.", "119870"),
    "hw_up": (HW + "IFPDT/4/IF_STATE(l)[15]:Interface GigabitEthernet0/0/12 has turned into UP state.", "119871"),
    "hw_loop": (HW + "LBDT/4/PORTTRAP(t)[16]:OID 1.3.6.1.4.1 Loopback exists on interface GigabitEthernet0/0/5.", "119880"),
    "hw_flap": (HW + "L2IFPPI/4/MFLPVLANALARM(t)[17]:OID 1.3.6 MAC move detected, VlanId = 30, MacAddress = 0011-2233-4455, Original-Port = GE0/0/1, Flapping port = GE0/0/2.", "119883"),
    "hw_save": (HW + "CFM/4/SAVE(s)[18]:The user chose Y when deciding whether to save the configuration to the device.", "119865"),
    "hw_other": (HW + "INFO/6/SUPPRESS_LOG(l)[19]:Last message repeated 2 times.", None),
    "cw_login": (CW + "SHELL/5/SHELL_LOGIN: netadmin logged in from 172.16.30.99.", "119860"),
    "cw_fail": (CW + "SHELL/5/SHELL_LOGINFAIL: admin failed to log in from 203.0.113.9 on VTY0.", "119861"),
    "cw_down": (CW + "IFNET/3/PHY_UPDOWN: Physical state on the interface GigabitEthernet1/0/7 changed to down.", "119870"),
    "cw_portsec": (CW + "PORTSEC/5/PORTSEC_VIOLATION: -IfName=GigabitEthernet1/0/3-MACAddr=aaaa-bbbb-cccc-VLANID=30-IfStatus=Up; Intrusion protection was triggered.", "119884"),
    "cw_cmd": (CW + "SHELL/6/SHELL_CMD: -Line=vty0-IPAddr=172.16.30.99-User=netadmin; Command is reboot", "119864"),
    "cw_bpdu": (CW + "STP/4/STP_BPDU_PROTECTION: BPDU-Protection port GigabitEthernet1/0/9 received BPDUs.", "119881"),
    "pc_up": (PC + "00076 ports: port 12 is now on-line", "119871"),
    "pc_fail": (PC + "00419 auth: Invalid user name/password on SSH session User 'guest' is trying to login from 203.0.113.9", "119861"),
    "pc_storm": (PC + "00884 FFI: port 7-Excessive Broadcasts. See help.", "119880"),
    "pc_login": (PC + "00179 mgr: SME SSH from 172.16.30.99 - MANAGER Mode", "119860"),
    "pc_fan": (PC + "00070 chassis: Fan failure: Fan 2 has failed", "119886"),
    "cx_login": (CX + "4655|LOG_INFO|AMM|1/1|User netadmin logged in from 172.16.30.99 through SSH session.", "119860"),
    "cx_down": (CX + "404|LOG_INFO|AMM|1/1|Link status for interface 1/1/3 is down", "119870"),
    "linux": ("Dec 19 10:00:00 web01 sshd[991]: Failed password for root from 203.0.113.9 port 22 ssh2", None),
}


def _rules():
    root = ET.fromstring(RULES.read_text(encoding="utf-8"))  # noqa: S314
    out = []
    for r in root.findall("rule"):
        rx = r.findtext("regex")
        out.append({"id": r.get("id"), "level": int(r.get("level")), "regex": re.compile(rx) if rx else None,
                    "parents": [x.strip() for x in (r.findtext("if_sid") or "").split(",") if x.strip()],
                    "no_log": r.findtext("options") == "no_log", "groups": r.findtext("group") or ""})
    return out


def _match(line: str) -> str | None:
    """Which rule would store this line: a parent must match, then the highest-level matching child wins. Lines that
    only match a parent are not stored (no_log)."""
    rules = _rules()
    parents = {r["id"] for r in rules if not r["parents"] and r["regex"] and r["regex"].search(line)}
    kids = [r for r in rules if r["regex"] and set(r["parents"]) & parents and r["regex"].search(line)]
    if not kids:
        return None
    won = max(kids, key=lambda r: r["level"])
    while True:                                                        # a matching child of the winner takes over
        nxt = [r for r in rules if r["regex"] and won["id"] in r["parents"] and r["regex"].search(line)]
        if not nxt:
            return won["id"] if won["level"] > 0 else None             # level 0 = Wazuh stores nothing
        won = min(nxt, key=lambda r: r["level"])


def test_ruleset_is_well_formed_and_matches_the_module():
    rules = _rules()
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)) and all(119850 <= int(i) <= 119899 for i in ids)
    assert all(r["no_log"] for r in rules if not r["parents"] and r["regex"] and r["level"] == 3 and int(r["id"]) < 119860)
    stored = {r["id"] for r in rules if not r["no_log"] and r["level"] > 0}
    assert stored == set(switches.KINDS)                               # every stored rule has a meaning on the page
    assert ET.fromstring(RULES.read_text(encoding="utf-8")).get("name") == f"{switches.GROUP},"  # noqa: S314


def test_sample_lines_reach_the_right_rule():
    for name, (line, want) in LINES.items():
        assert _match(line) == want, name


def test_details_read_from_the_line():
    p = switches.parse(LINES["hw_fail"][0])
    assert p == {"vendor": "Huawei", "host": "ATH-SW-01", "user": "admin", "from": "203.0.113.9", "port": None, "command": None}
    p = switches.parse(LINES["hw_cmd"][0])
    assert p["user"] == "netadmin" and p["command"] == "ip address 10.1.1.1 24" and p["from"] == "172.16.30.99"
    assert switches.parse(LINES["hw_down"][0])["port"] == "GigabitEthernet0/0/12"
    p = switches.parse(LINES["cw_login"][0])
    assert p["vendor"] == "HPE Comware" and p["host"] == "HPE-CORE" and p["user"] == "netadmin" and p["from"] == "172.16.30.99"
    assert switches.parse(LINES["cw_cmd"][0])["command"] == "reboot"
    p = switches.parse(LINES["pc_fail"][0])
    assert p["vendor"] == "HP / Aruba" and p["host"] is None and p["user"] == "guest" and p["from"] == "203.0.113.9"
    assert switches.parse(LINES["pc_storm"][0])["port"] == "7"
    p = switches.parse(LINES["cx_login"][0])
    assert p["vendor"] == "Aruba CX" and p["host"] == "ATH-CX-01" and p["user"] == "netadmin"
    assert switches.parse(LINES["cx_down"][0])["port"] == "1/1/3"
    assert switches.parse("Dec 19 10:00:00 2026 %%10SHELL/5/SHELL_LOGIN: a logged in from 10.1.1.1.")["host"] is None
    assert switches.device_name(LINES["pc_up"][0], "172.16.40.5") == "172.16.40.5"
    assert switches.device_name(LINES["hw_login"][0], "172.16.40.9") == "ATH-SW-01"
    assert switches.parse(None)["vendor"] == "Switch"


def _hit(i, key, ts, location="172.16.40.9"):
    line, rule_id = LINES[key]
    level = next(r["level"] for r in _rules() if r["id"] == rule_id)
    return {"_index": "wazuh-alerts-4.x-2026.12.19", "_id": f"sw{i}",
            "_source": {"timestamp": ts.isoformat(), "location": location, "full_log": line,
                        "agent": {"id": "000", "name": "tsh-siem"}, "manager": {"name": "tsh-siem"},
                        "rule": {"id": rule_id, "level": level, "description": "Switch event",
                                 "groups": ["cybersentinel_switch"]}}}


def test_alert_is_named_after_the_switch():
    now = datetime.now(UTC)
    r = wazuh.normalise(_hit(1, "hw_fail", now))
    assert r["agent_name"] == "ATH-SW-01" and r["agent_ip"] == "172.16.40.9" and r["agent_id"] is None
    assert r["level"] == 5 and r["severity"] == "medium" and r["raw"]["full_log"].endswith("AccessType=STELNET)")
    r = wazuh.normalise(_hit(2, "pc_up", now, "172.16.40.5"))
    assert r["agent_name"] == "172.16.40.5" and r["level"] == 3
    other = _hit(3, "hw_fail", now)
    other["_source"]["rule"]["groups"] = ["syslog"]
    assert wazuh.normalise(other)["agent_name"] == "tsh-siem"          # other Wazuh alerts are untouched


def test_page(client, login_as, db):
    now = datetime.now(UTC)
    keys = ["hw_login", "hw_fail", "hw_cmd", "hw_down", "hw_down", "hw_down", "hw_loop", "hw_save"]
    rows = [wazuh.normalise(_hit(i, k, now - timedelta(minutes=i))) for i, k in enumerate(keys)]
    rows.append(wazuh.normalise(_hit(50, "pc_fail", now - timedelta(minutes=2), "172.16.40.5")))
    rows.append(wazuh.normalise(_hit(51, "hw_loop", now - timedelta(days=3))))       # outside the window
    own = _hit(52, "hw_cmd", now)                                      # stored before rule 119863: hidden on the page
    own["_source"]["full_log"] = LINES["hw_cmd_system"][0].replace("ATH-CORE-SW", "ATH-SW-01")
    rows.append(wazuh.normalise(own))
    db.add_all([Alert(**r) for r in rows])
    db.commit()
    login_as(["soc_analyst"])
    body = client.get("/api/v1/switches/summary").json()
    assert body["receiving"] and body["kpis"] == {"switches": 2, "problems": 1, "failed_logins": 2, "changes": 1, "port_down": 3}
    first = body["devices"][0]
    assert first["name"] == "ATH-SW-01" and first["vendor"] == "Huawei" and first["problems"] == 1 and first["port_down"] == 3
    assert body["devices"][1]["name"] == "172.16.40.5" and body["devices"][1]["vendor"] == "HP / Aruba"
    assert body["problems"][0]["kind"] == "loop" and body["problems"][0]["port"] == "GigabitEthernet0/0/5"
    assert body["flapping"] == [{"device": "ATH-SW-01", "port": "GigabitEthernet0/0/12", "count": 3}]
    cmd = next(e for e in body["access"] if e["kind"] == "command")
    assert cmd["user"] == "netadmin" and cmd["command"] == "ip address 10.1.1.1 24"
    assert client.get("/api/v1/switches/summary?hours=1000").status_code == 422
    login_as(["ai_admin"])
    assert client.get("/api/v1/switches/summary").status_code == 403


def test_page_before_any_switch_sends(client, login_as):
    login_as(["soc_analyst"])
    body = client.get("/api/v1/switches/summary").json()
    assert body["receiving"] is False and body["devices"] == [] and body["kpis"]["switches"] == 0
