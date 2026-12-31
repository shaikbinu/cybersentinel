"""A verdict on every open incident, from fixed rules plus evidence from every source. The AI never decides.

Verdicts:  confirmed (malicious, act now) · likely (malicious, act now) · check (a person must look) ·
           expected (benign or already stopped: handled automatically) · false_positive (handled automatically)

Evidence comes from the incident's own alerts and, for the computers involved (resolved by who.Directory):
SentinelOne and Wazuh alerts on the same computer, Clear NDR detections from it, what the FortiGate blocked or let
through, and known-bad lists. "expected" and "false_positive" take the incident off the "Needs action" queue with the
reason; a person can move it back, after which it is never handled automatically again. Every change is audited.
"""

import ipaddress
import logging
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import audit
from .db import scope_of
from .models import Alert, ConnectorStatus, Incident, IncidentAlert, IncidentNote

log = logging.getLogger("cybersentinel.verdict")
LABELS = {"confirmed": "Confirmed malicious", "likely": "Likely malicious", "check": "Needs check",
          "patch": "Patch needed", "expected": "Expected / handled", "false_positive": "False positive"}
# Risk 0-100 behind each verdict, used with the AI score to sort the Needs action queue
SCORE = {"confirmed": 95, "likely": 80, "check": 55, "patch": 40, "expected": 10, "false_positive": 0}
# Wazuh groups that mean an attack tool or malware, not routine noise (logon failures, application errors)
STRONG_WAZUH = {"malware", "virus", "rootkit", "trojan", "ransomware", "exploit", "attack", "web_attack",
                "sql_injection", "virustotal", "yara", "rootcheck"}
HANDLED = ("expected", "false_positive")
BEACON_KEEP = 500    # blocked requests to one site, per computer, from which a person looks at it
SOFT_BASIS = {"basis_newcountry", "basis_travel"}     # a sign-in flagged for its place alone
EVERY = 300          # seconds between full passes when nothing new arrived
NEWEST = 500         # open incidents judged every pass, newest first
IN_TURN = 300        # older open incidents judged per pass on top of those, in turn
_last: dict = {}        # per customer: one customer's pass never postpones another's


@dataclass
class Verdict:
    verdict: str
    confidence: int
    reason: str
    action: str
    evidence: list[dict] = field(default_factory=list)
    score: int | None = None

    def risk(self) -> int:
        return self.score if self.score is not None else SCORE.get(self.verdict, 50)

    @property
    def handled(self) -> bool:
        return self.verdict in HANDLED


def _private(ip: str | None) -> bool:
    from .incidents import _private as p
    return p(ip)


def _is_ip(v: str | None) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


class Context:
    """What one pass needs: the address directory, threat lists and site ranges (IPsec peers)."""

    def __init__(self, db: Session, now: datetime):
        from .intel import Matcher
        from .who import Directory
        self.db, self.now = db, now
        self.who = Directory.load(db, now)
        self.matcher = Matcher.load(db)
        st = ConnectorStatus.find(db, "fortigate")
        snap = ((st.detail or {}).get("snapshot") or {}) if st else {}
        self.sites: dict[str, str] = {}               # /24 of each IPsec peer -> tunnel name (partner or branch)
        for t in snap.get("ipsec") or []:
            try:
                net = ipaddress.ip_network(f"{t.get('peer')}/24", strict=False)
                self.sites[str(net)] = str(t.get("name") or "")
            except ValueError:
                continue

        from . import integrations
        self.trusted_nets = []
        for part in str(integrations.settings(db, "fortigate").get("trusted_ranges") or "").replace(";", ",") \
                .split(","):
            try:
                if part.strip():
                    self.trusted_nets.append(ipaddress.ip_network(part.strip(), strict=False))
            except ValueError:
                continue

    def trusted(self, ip: str | None) -> str | None:
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return None
        return next((str(n) for n in self.trusted_nets if a in n), None)

    def vpn_history(self, users: set[str], remote: str, before: datetime) -> list[str]:
        """Users among these who had a successful VPN login from this address before the given time."""
        if not users or not remote:
            return []
        from .connectors import fortigate
        # A login that sits in an open incident nobody has settled is a question, not history (vpn_logins leaves it
        # out): without this an attacker's first login made the address "known" for the same incident a day later.
        seen = {u for _, u in fortigate.vpn_logins(self.db, remote, before, timedelta(days=90))}
        return sorted(seen & users)

    def site_of(self, ip: str | None) -> str | None:
        try:
            return self.sites.get(str(ipaddress.ip_network(f"{ip}/24", strict=False)))
        except ValueError:
            return None

    def host_evidence(self, ips: set[str], names: set[str]) -> list[dict]:
        """Endpoint, network and firewall evidence about these computers in the last 24 hours."""
        if not ips and not names:
            return []
        since = self.now - timedelta(hours=24)
        out = []
        conds = []
        if names:
            conds.append(Alert.agent_name.in_(sorted(names)))
        if ips:
            conds.append(Alert.agent_ip.in_(sorted(ips)))
        if conds:
            rows = self.db.execute(select(Alert.source, Alert.rule_description, Alert.level, Alert.rule_groups).where(
                Alert.ts >= since, Alert.source.in_(("sentinelone", "wazuh")), or_(*conds),
                Alert.level >= 8).limit(300)).all()

            def strong(r) -> bool:   # a SentinelOne detection, or Wazuh at its top levels or in a malware group
                return r[0] == "sentinelone" or r[2] >= 12 or bool(STRONG_WAZUH & set(r[3] or []))
            for is_strong in (True, False):
                part = [r for r in rows if strong(r) == is_strong]
                for src, n in Counter(r[0] for r in part).items():
                    top = Counter(r[1] for r in part if r[0] == src).most_common(2)
                    label = "SentinelOne" if src == "sentinelone" else "Wazuh"
                    out.append({"source": label, "weight": "against" if is_strong else "neutral", "strong": is_strong,
                                "text": (f"{n} serious endpoint alert(s) on this computer in 24 h: " if is_strong else
                                         f"{n} routine endpoint alert(s) in 24 h (context only, not evidence of an "
                                         "attack): ") + "; ".join(f"{t} ({c})" for t, c in top)})
        if ips:
            from .ndr_findings import KINDS, kind_of
            sigs = self.db.execute(select(Alert.rule_description).where(
                Alert.ts >= since, Alert.source == "clear_ndr", Alert.src_ip.in_(sorted(ips))).limit(2000)).scalars()
            kinds = Counter(k for s in sigs if (k := kind_of(s or "")) in ("NET-11", "NET-12", "NET-13"))
            for k, n in kinds.items():
                out.append({"source": "Clear NDR", "weight": "against",
                            "text": f"{KINDS[k][1]} from this computer: {n} alert(s) in 24 h ({k})"})
            web = self.db.execute(select(Alert.rule_groups).where(
                Alert.ts >= since, Alert.source == "fortigate", Alert.src_ip.in_(sorted(ips)),
                Alert.rule_groups.any("malicious_site")).limit(5000)).scalars().all()
            allowed = sum(1 for g in web if "allowed" in (g or []))
            if web:
                out.append({"source": "FortiGate", "weight": "against" if allowed else "neutral",
                            "text": f"{len(web)} request(s) to malicious sites in 24 h, "
                                    + (f"{allowed} NOT blocked" if allowed else "all blocked")})
        return out


def _alerts(db: Session, inc: Incident, limit: int = 500) -> list[Alert]:
    """The newest alerts of an incident, and, when it has more than fit, the ones a verdict must never miss however
    old: a request that was let through, a successful sign-in, a critical alert. Without them one allowed visit
    followed by hundreds of blocked ones would read as "every request was blocked"."""
    base = select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id).where(
        IncidentAlert.incident_id == inc.id)
    rows = list(db.execute(base.order_by(Alert.ts.desc()).limit(limit)).scalars())
    if len(rows) == limit:
        rows += list(db.execute(base.where(
            Alert.id.not_in([a.id for a in rows]),
            or_(Alert.rule_groups.any("allowed"), Alert.rule_groups.any("authentication_success"), Alert.level >= 12))
            .order_by(Alert.level.desc(), Alert.ts.desc()).limit(200)).scalars())
    return rows


def _hosts(inc: Incident, alerts: list[Alert], ctx: Context) -> tuple[set[str], set[str], list[dict]]:
    """Internal addresses and computer names involved, with who is behind each address."""
    from .incidents import host_key
    ips: set[str] = set()
    names: set[str] = set()
    for v in (inc.src_ip, inc.agent_name, inc.subject):
        if v and _is_ip(v) and _private(v):
            ips.add(v)
        elif v and not _is_ip(v) and inc.rule not in ("m365_account", "cloud_spray", "known_bad_ip") \
                and "@" not in v and " " not in v:
            names.add(v)
    for a in alerts[:200]:
        h = host_key(a)
        if h and _is_ip(h) and _private(h):
            ips.add(h)
        elif h and a.source in ("sentinelone", "wazuh"):
            names.add(h)
            if a.agent_ip and _private(a.agent_ip):
                ips.add(a.agent_ip)
    for n in list(names):
        ips |= ctx.who.ips_of(n)
    ev = []
    for ip in sorted(ips)[:5]:
        h = ctx.who.get(ip)
        names |= h.names
        if h.names or h.vpn_user or h.dns_server:
            agents = f" (agents: {', '.join(sorted(h.agents))})" if h.agents else \
                " (no SentinelOne or Wazuh agent seen with this address)"
            ev.append({"source": "Directory", "weight": "neutral", "text": f"{ip} is {h.label()}{agents}"})
    return ips, names, ev


def judge(inc: Incident, alerts: list[Alert], ctx: Context) -> Verdict:
    from .rulebook import THREATS
    ips, names, who_ev = _hosts(inc, alerts, ctx)
    host_ev = ctx.host_evidence(ips - {ip for ip in ips if ctx.who.get(ip).dns_server}, names)
    against = [e for e in host_ev if e["weight"] == "against"]
    evidence = who_ev + host_ev
    steps = THREATS.get(inc.code or "", (None, None, []))[2]
    default_action = " ".join(steps) or "Read the alerts and decide."
    v = _rule_verdict(inc, alerts, ctx, against, evidence, default_action)
    # Serious endpoint evidence on the same computer outweighs a benign or open reading; weaker signs (network
    # findings, routine endpoint alerts) can only stop an automatic handling. Patching and superseded records keep
    # their verdict.
    strong = [e for e in host_ev if e.get("strong")]
    if v.verdict in ("patch", "false_positive"):
        return v
    if strong and v.verdict in ("expected", "check"):
        return Verdict("likely", 75, v.reason + " However, SentinelOne or Wazuh reports a serious detection on the "
                       "same computer (see evidence).", "Check this computer now with SentinelOne (Deep Visibility, "
                       "threats) and isolate it if the activity is not explained. " + v.action, v.evidence)
    if against and v.verdict == "expected":
        # Name what was found: the sentence that nothing else points to an infection is not true here.
        found = "; ".join(str(e["text"]) for e in against[:2])
        return Verdict("check", 60, v.reason.replace(NOTHING_ELSE, "") + " Not handled automatically, because the "
                       f"same computer shows other activity worth a look: {found}.", v.action, v.evidence)
    return v


NOTHING_ELSE = (" and nothing else points to an infection on this computer (no SentinelOne or Wazuh alert, no "
                "suspicious network detections)")


def _vpn_pair(a: Alert) -> tuple[str, str]:
    """(outside address, user name) of a VPN login alert."""
    raw = a.raw or {}
    return str(raw.get("remip") or a.src_ip or ""), str(raw.get("user") or "")


def _vpn_typos(ctx: Context, addr: str, user: str, logins: list[Alert]) -> int:
    """Failed logins before this user's logins from this address, when every login is explained by the user mistyping
    (connectors.fortigate.own_typos) and the address is on no known-bad list; else 0."""
    from .connectors import fortigate
    if not user or not addr or not logins or any("known-bad" in (a.rule_description or "") for a in logins):
        return 0
    fails = fortigate.vpn_fails(ctx.db, addr, min(a.ts for a in logins) - timedelta(hours=24),
                                max(a.ts for a in logins))
    counts = [fortigate.own_typos(fails, user, a.ts) for a in logins]
    return max(counts) if all(counts) else 0


def _vpn_shared(ctx: Context, addr: str, user: str, logins: list[Alert]) -> int:
    """The number of users of an address, when every one of these logins followed only failed logins by names that
    get in from that address themselves (connectors.fortigate.colleagues) and the address is on no known-bad list;
    else 0. A name that got in after the login counts too: the colleague who mistyped and succeeded a minute later."""
    from .connectors import fortigate
    if not addr or not logins or any("known-bad" in (a.rule_description or "") for a in logins):
        return 0
    first, last = min(a.ts for a in logins), max(a.ts for a in logins)
    fails = fortigate.vpn_fails(ctx.db, addr, first - timedelta(hours=24), last)
    span = fortigate.SHARED_SPAN + (ctx.now - first)
    known = fortigate.vpn_users(ctx.db, addr, ctx.now + timedelta(minutes=1), span)
    return len(known) if all(fortigate.colleagues(fails, known, user, a.ts) for a in logins) else 0


def _names(found: Counter) -> str:
    """The failed names a person should look at, most tried first. They are text an outsider chose: clipped."""
    top = ["".join(ch for ch in n if ch.isprintable())[:32] or "(empty name)" for n, _ in found.most_common(5)]
    return ", ".join(top) + (f" and {len(found) - 5} more" if len(found) > 5 else "")


def _vpn_open(ctx: Context, addr: str, user: str, logins: list[Alert]) -> str:
    """Why these logins of one user from one address stay open: which condition of the mistyping rule failed, for
    how many of them, and the failed names it is about. A verdict that only says "check" leaves the analyst to find
    out what the rule already knows."""
    from .connectors import fortigate
    if not addr or not logins:
        return ""
    if any("known-bad" in (a.rule_description or "") for a in logins):
        return f"{addr} is on a known-bad list"
    first, last = min(a.ts for a in logins), max(a.ts for a in logins)
    fails = fortigate.vpn_fails(ctx.db, addr, first - timedelta(hours=24), last)
    span = fortigate.SHARED_SPAN + (ctx.now - first)
    known = fortigate.vpn_users(ctx.db, addr, ctx.now + timedelta(minutes=1), span)
    count: Counter = Counter()
    found: dict[str, Counter] = defaultdict(Counter)
    for a in logins:
        why, names = fortigate.mistyping(fails, known, user, a.ts)
        if why:
            count[why] += 1
            for n, c in names.items():
                found[why][n] = max(found[why][n], c)
    parts = []
    if count["stranger"]:
        parts.append(f"{count['stranger']} followed a failed login with a name that never got in from this address "
                     f"({_names(found['stranger'])})")
    if count["many"]:
        parts.append(f"{count['many']} followed more than {fortigate.TYPO_MAX} failed logins with this user's own "
                     f"name ({max(found['many'].values())} at most)")
    if count["crowd"]:
        parts.append(f"{count['crowd']} followed failed logins with more names than people mistyping make "
                     f"({len(found['crowd'])} names, {len(known)} users log in from this address)")
    if count["none"]:
        parts.append(f"{count['none']} have no failed login stored in the 24 hours before them")
    if not parts:
        return ""
    return f"of {len(logins)} login(s) by {user or 'an unknown user'} from {addr}, " + "; ".join(parts)


def _mfa_known_missing(alerts: list[Alert]) -> bool:
    """A successful sign-in whose record says no MFA was asked for. A record that is silent about MFA (the v1.0
    sign-in log, read before the MFA result was collected) does not count: silence is not "no MFA"."""
    for a in alerts:
        facts = (a.raw or {}).get("facts") or {}
        if "authentication_success" in (a.rule_groups or []) and facts.get("mfa_satisfied") is False \
                and facts.get("mfa_source") == "sign-in log":
            return True
    return False


def _only_travel(alerts: list[Alert], ctx: Context) -> str | None:
    """The countries, when every flagged successful sign-in was flagged for its place alone (a new country, or two
    countries close in time), passed MFA and came from an address on no threat list. None otherwise."""
    oks = [a for a in alerts if "authentication_success" in (a.rule_groups or []) and a.level >= 10]
    places = set()
    for a in oks:
        raw = a.raw or {}
        basis = {g for g in (a.rule_groups or []) if g.startswith("basis_")}
        if not basis or basis - SOFT_BASIS or (raw.get("facts") or {}).get("mfa_satisfied") is not True \
                or ctx.matcher.match(a.src_ip):
            return None
        places.add(str(raw.get("country") or "unknown country"))
    return ", ".join(sorted(places)) if oks else None


def _rule_verdict(inc: Incident, alerts: list[Alert], ctx: Context, against: list[dict], evidence: list[dict],
                  default_action: str) -> Verdict:
    from .incidents import blocked
    rule, title = inc.rule, inc.title or ""
    sources = {a.source for a in alerts}

    # A vulnerability is a patching job, not an attack: its own verdict, priority from CISA KEV
    blob = title + " " + " ".join((a.rule_description or "") for a in alerts[:50])
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", blob)))
    if cves and (title.startswith("CVE-") or (inc.code or "").startswith("VU-") or any(
            "vulnerability" in g for a in alerts[:50] for g in (a.rule_groups or []))):
        from .models import AdComputer, Kev
        kev = [k for c in cves[:20] if (k := ctx.db.get(Kev, c))]
        hosts = sorted({a.agent_name for a in alerts if a.agent_name})
        ev = [{"source": "Wazuh", "weight": "neutral", "text": f"{', '.join(cves[:5])} on {len(hosts)} host(s): "
               f"{', '.join(hosts[:6])}"}]
        # host criticality from the latest AD assessment: a domain controller or a server weighs more
        short = {h.split(".")[0].lower() for h in hosts}
        ad = ctx.db.execute(select(AdComputer.name, AdComputer.is_dc, AdComputer.os)
                            .where(AdComputer.name.in_(sorted(short)))).all() if short else []
        dcs = sorted(n for n, dc, _ in ad if dc)
        servers = sorted(n for n, dc, os_ in ad if not dc and "server" in (os_ or "").lower())
        if not ad and "server" in title.lower():
            servers = hosts
        bump = 15 if dcs else 10 if servers else 0
        if dcs or servers:
            ev.append({"source": "Active Directory", "weight": "neutral", "text":
                       (f"Domain controller(s): {', '.join(dcs[:4])}. " if dcs else "")
                       + (f"Server(s): {', '.join(servers[:4])}." if servers else "")})
        if kev:
            ransom = any(k.ransomware for k in kev)
            ev.append({"source": "CISA KEV", "weight": "against",
                       "text": f"{', '.join(k.cve for k in kev)} is exploited in real attacks"
                       + (", used by ransomware" if ransom else "")
                       + (f"; CISA fix-by {kev[0].due_date}" if kev[0].due_date else "")})
            return Verdict("patch", 80, "A vulnerability that attackers are exploiting today is present on these "
                           "hosts. This is not an attack in progress, but it is one of the first ways in.",
                           "Patch the listed hosts first (Vulnerabilities page, by host); if a patch is not possible "
                           "yet, restrict access to the service.", ev, score=min(90, (75 if ransom else 65) + bump))
        return Verdict("patch", 80, "A vulnerability to patch on these hosts. Not an attack in progress, and not "
                       "known to be exploited in the wild.", "Install the vendor update in the next patch cycle "
                       "(Vulnerabilities page, by host).", ev, score=35 + bump)

    # Network alerts grouped under the sensor's own name (before per-host correlation): superseded
    if rule in ("attack_chain", "spread", "high_level") and sources == {"clear_ndr"} and inc.agent_name \
            and not _is_ip(inc.agent_name):
        return Verdict("false_positive", 90, f"These alerts were grouped under the network sensor's name "
                       f"({inc.agent_name}), mixing many computers and the DNS servers. Each computer is now judged on "
                       "its own: see the Clear NDR findings on Alerts.", "Nothing to do here.", evidence)

    if rule == "web_threat":
        allowed = sum(1 for a in alerts if "allowed" in (a.rule_groups or []))
        sites = Counter(str((a.raw or {}).get("hostname") or a.rule_description) for a in alerts)
        evidence = evidence + [{"source": "FortiGate", "weight": "against" if allowed else "for",
                                "text": f"{len(alerts)} request(s) to {len(sites)} malicious site(s); "
                                        + (f"{allowed} were NOT blocked" if allowed else "every one was blocked")}]
        if allowed:
            return Verdict("likely", 70, "This computer reached a site rated malicious or phishing; the firewall did "
                           "not stop it.", "Check the computer with SentinelOne now; if a phishing page was reached, "
                           "reset the user's password and revoke sessions.", evidence)
        if "keeps trying" in title and (inc.alert_count or 0) >= BEACON_KEEP:
            return Verdict("check", 55, "Every request was blocked, but one site is requested over and over "
                           f"({inc.alert_count} requests), which looks like a program calling home.",
                           "Find the program making the requests (SentinelOne Deep Visibility on this computer, or "
                           "the browser extensions) and remove it.", evidence)
        if "keeps trying" in title:
            # A few dozen blocked requests to one advertising or spam site is what a browser tab or a phone app does.
            # judge() still returns it to a person when the same computer shows endpoint or network detections.
            return Verdict("expected", 75, f"The firewall blocked every request ({inc.alert_count or len(alerts)} to "
                           "one site) and nothing else points to an infection on this computer (no SentinelOne or "
                           "Wazuh alert, no suspicious network detections).", "Nothing to do; it comes back to Needs "
                           f"action if anything gets through, the requests pass {BEACON_KEEP}, or the computer shows "
                           "other activity.", evidence)
        return Verdict("expected", 80, "The firewall blocked every request and nothing else points to an infection "
                       "on this computer (no SentinelOne or Wazuh alert, no suspicious network detections).",
                       "Nothing to do; it comes back to Needs action if anything gets through or the computer shows "
                       "other activity.", evidence)

    if rule == "known_bad_ip":
        n_blocked = sum(1 for a in alerts if blocked(a))
        evidence = evidence + [{"source": "FortiGate", "weight": "for" if inc.severity in ("low", "medium")
                                else "against", "text": inc.summary[:300]}]
        if inc.severity in ("low", "medium"):
            return Verdict("expected", 85, "Internet addresses on threat lists tried to connect or sign in and "
                           f"failed; the firewall stopped them ({n_blocked} blocked).", "Nothing to do. Keep MFA on "
                           "the VPN; consider blocking the threat lists at the edge.", evidence)
        return Verdict("likely", 70, "Traffic to or from an address on a threat list got through, or an internal "
                       "computer connected out to one.", "Check the internal computer named in the evidence with "
                       "SentinelOne and block the address on the firewall.", evidence)

    if rule == "lateral_movement":
        return Verdict("check", 65, "An internal computer sent remote commands or program files to other computers. "
                       "IT admin tools and software deployment do this too, so a person must confirm; it is never "
                       "handled automatically.", default_action, evidence)

    if rule == "sysmon":
        return Verdict("check", 65, "Sysmon recorded program activity that attackers use (the alerts name the program "
                       "and its command line). Admin tools and scripts can do the same, so a person must confirm; it "
                       "is never handled automatically.", default_action, evidence)

    if rule == "vpn_repeat":
        who = inc.subject or "this user"
        return Verdict("check", 60, f"The VPN name of {who} keeps failing from {inc.src_ip}, an address this user "
                       f"got in from before, and has not got in since ({len(alerts)} failed logins). Most often a "
                       "device that still tries an old password; it can also be a locked account or somebody at that "
                       "address guessing. It is never handled automatically.",
                       f"Ask {who} whether a device still has an old VPN password saved. If they did not try to log "
                       "in, reset the password and look at who else uses that address.", evidence)

    if any(a.rule_id == "fgt-vpn-login-ok" for a in alerts):
        ok = [a for a in alerts if a.rule_id == "fgt-vpn-login-ok"]
        # Every login is judged, each address with its own user: one explained login must not explain another.
        pairs = sorted({_vpn_pair(a) for a in ok})
        before = min(a.ts for a in ok) - timedelta(hours=24)
        explained, open_pairs = [], []
        for addr, user in pairs:
            site_range = ctx.trusted(addr)
            if site_range:
                explained.append(f"{addr} is in the trusted site range {site_range}")
            elif user and ctx.vpn_history({user}, addr, before=before):
                explained.append(f"{user} logged in successfully from {addr} before (more than a day earlier)")
            elif (typos := _vpn_typos(ctx, addr, user, [a for a in ok if _vpn_pair(a) == (addr, user)])):
                explained.append(f"{user} mistyped the password before logging in from {addr} ({typos} failed "
                                 "login(s), all with that user's own name)")
            elif (size := _vpn_shared(ctx, addr, user, [a for a in ok if _vpn_pair(a) == (addr, user)])):
                explained.append(f"{addr} is a shared address ({size} users log in from it) and every failed login "
                                 "there carried the name of one of them")
            else:
                open_pairs.append((addr, user))
        remote = (open_pairs or pairs)[0][0]
        users = Counter(str((a.raw or {}).get("user") or "") for a in ok if (a.raw or {}).get("user"))
        if open_pairs:
            users = Counter(u for _, u in open_pairs if u)
        user_txt = ", ".join(u for u, _ in users.most_common(3)) or "unknown user"
        site = ctx.site_of(remote)
        if site:
            evidence = evidence + [{"source": "FortiGate", "weight": "neutral", "text": f"{remote} is in the same /24 "
                                    f"network as the IPsec peer of tunnel {site} (a partner or branch office?). Not "
                                    "proof on its own: add the range under trusted sites on the FortiGate card if "
                                    "it is one."}]
        if not open_pairs:
            why = "; ".join(explained[:3])
            evidence = evidence + [{"source": "FortiGate", "weight": "for", "text": why}]
            return Verdict("expected", 80, f"The VPN login matches a known pattern: {why}. The failed attempts from "
                           f"that address are most likely people there mistyping. User(s): {user_txt}.",
                           "Nothing to do; it comes back if the user or address changes.", evidence)
        if len(open_pairs) > 1:
            evidence = evidence + [{"source": "FortiGate", "weight": "against", "text": "Logins not explained: "
                                    + "; ".join(f"{u or 'unknown user'} from {a}" for a, u in open_pairs[:6])}]
        details = [d for d in (_vpn_open(ctx, addr, user, [a for a in ok if _vpn_pair(a) == (addr, user)])
                               for addr, user in open_pairs[:3]) if d]
        evidence = evidence + [{"source": "FortiGate", "weight": "against", "text": "Not explained: " + d}
                               for d in details]
        return Verdict("check", 60, f"A VPN login succeeded from {remote} after failed logins from the same "
                       f"address, and this user has not been seen from there before. User(s): {user_txt}."
                       + (f" Why it stays open: {details[0]}." if details else ""),
                       f"Call {user_txt} to confirm the login; if it was not them, disable the account, reset the "
                       "password and end the VPN session on the FortiGate.", evidence)

    if alerts and all("mailbox" in (a.rule_groups or []) for a in alerts):
        return Verdict("check", 65, "A rule or setting on this mailbox hides mail, forwards it or gives someone else "
                       "access. Attackers do this right after taking over an account, so that the owner does not see "
                       "the replies; users also do it themselves (newsletters, a shared mailbox).",
                       "Ask the mailbox owner whether they made the change named in the alert. If not: remove it, "
                       "revoke the account's sessions, reset the password and check its sign-ins and MFA methods.",
                       evidence)

    if rule == "m365_account" or (inc.code or "").startswith("ID-"):
        t = title.lower()
        if "emergency account" in t:
            return Verdict("check", 80, "The emergency (break-glass) account should never sign in.",
                           "Find out who used it today; if nobody did, treat it as an attack: change its password and "
                           "review its sign-ins.", evidence)
        after_attack = "succeeded" in t and ("mfa not satisfied" in t or "mfa not recorded" in t)
        if after_attack and not _mfa_known_missing(alerts):
            return Verdict("check", 60, "A sign-in to this account succeeded from an outside address after attempts "
                           "on it. The sign-in record does not say whether MFA was done, so this is not proof that "
                           "an attacker is in: it can equally be the user.",
                           "Ask the user whether they signed in at that time and from that place. If it was not "
                           "them: revoke sessions, reset the password and check the MFA methods, inbox rules and "
                           "forwarding.", evidence)
        if after_attack:
            # The sign-in went through (this is not a blocked attempt), and its record shows no MFA.
            return Verdict("likely", 75, "A sign-in to this account succeeded from an outside address after attempts "
                           "on it, and its record shows no MFA. Either an attacker has the password and is in the "
                           "account, or it was the user from a new place: the records cannot tell which.",
                           "Phone the user now. If it was not them: revoke sessions, reset the password and check "
                           "the MFA methods, inbox rules and forwarding. Either way, find out why MFA was not asked "
                           "for (Conditional Access).", evidence)
        travel = _only_travel(alerts, ctx)
        bad_rep = any((f or {}).get("key") == "reputation_bad" for f in (inc.score_factors or []))
        if travel and not bad_rep and "under attack" not in t:
            return Verdict("expected", 70, "The only unusual thing about this sign-in is the place (" + travel + "). "
                           "It passed MFA, Entra ID raised no risk on it, the address is on no threat list and the "
                           "account is not an administrator: most likely the user travelling or on a VPN.",
                           "Nothing to do; it comes back to Needs action if failed attempts, a risk detection or a "
                           "sign-in without MFA follow. A stolen session can also look like this, so the Drop check "
                           "samples these.", evidence)
        return Verdict("check", 55, "Unusual sign-in activity on this account; the evidence decides.", default_action,
                       evidence)

    if inc.code == "EP-05":
        return Verdict("likely", 70, "SentinelOne detected a threat on this endpoint.", default_action, evidence)
    if (inc.code or "").startswith("VU-") or rule == "vulnerability":
        return Verdict("check", 60, "A vulnerability to patch, not an attack in progress.", default_action, evidence)
    return Verdict("check", 50, "No rule settles this one automatically; it needs a person.", default_action, evidence)


def refresh(db: Session, now: datetime | None = None, force: bool = False) -> dict:
    """Judge every open incident. Throttled to once every 5 minutes unless new alerts arrived. Commits."""
    from . import ai_risk, causes
    from .incidents import OPEN
    who = scope_of(db)
    if not force and time.monotonic() - _last.get(who, -EVERY) < EVERY:
        return {}
    _last[who] = time.monotonic()
    now = now or datetime.now(UTC)
    ctx = Context(db, now)
    unenforced = causes.mfa_unenforced(db)
    handled = returned = 0
    todo = db.execute(select(Incident).where(Incident.status.in_(OPEN)).order_by(Incident.id.desc())
                      .limit(NEWEST)).scalars().all()
    if len(todo) == NEWEST:      # more are open: the older ones take turns, longest unjudged first, so none is skipped
        oldest_first = (Incident.verdict_at.asc().nulls_first(), Incident.id)
        todo += db.execute(select(Incident).where(Incident.status.in_(OPEN), Incident.id < todo[-1].id)
                           .order_by(*oldest_first).limit(IN_TURN)).scalars().all()
    for inc in todo:
        alerts = _alerts(db, inc)
        v = judge(inc, alerts, ctx)
        inc.verdict, inc.verdict_confidence = v.verdict, v.confidence
        inc.verdict_reason, inc.verdict_action = v.reason[:1000], v.action[:1000]
        inc.verdict_evidence, inc.verdict_at, inc.verdict_score = v.evidence[:20], now, v.risk()
        inc.cause = causes.of(inc, alerts, v.verdict, unenforced, ctx.matcher.match)
        if v.handled and not inc.handled_auto and not inc.handled_override and not ai_risk.held_by_ai(inc):
            inc.handled_auto, inc.handled_reason = True, v.reason[:500]
            handled += 1
            db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                                text=f"Handled automatically ({LABELS[v.verdict]}): {v.reason}"[:4000]))
            audit.record(db, "incident.auto_handled", actor="system", object_type="incident", object_id=str(inc.id),
                         details={"verdict": v.verdict, "reason": v.reason[:300]})
        elif not v.handled and inc.handled_auto:
            inc.handled_auto, inc.handled_reason = False, None
            returned += 1
            db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                                text=f"Back on Needs action ({LABELS[v.verdict]}): {v.reason}"[:4000]))
            audit.record(db, "incident.needs_action", actor="system", object_type="incident", object_id=str(inc.id),
                         details={"verdict": v.verdict})
    db.flush()
    causes.ungroup_small(db, OPEN)
    db.commit()
    return {"auto_handled": handled, "returned": returned}
