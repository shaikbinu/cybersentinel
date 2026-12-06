"""Practical response steps for an incident, chosen from what its alerts show (FortiGate, Microsoft 365). Shown on the
incident page and given to the local AI as reference steps. Advice only: nothing is ever changed on a device.

Commands are FortiOS 7.4 CLI; check them against the firmware in use before applying, in a change window."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Alert, IncidentAlert

AUTH_FAIL = {"authentication_failed", "authentication_failures", "invalid_login", "brute_force"}

VPN_BRUTE_FORCE = {
    "id": "fgt_sslvpn_bruteforce",
    "title": "SSL VPN brute force: harden the VPN portal on the FortiGate",
    "steps": [
        "Check that none of the attempted user names is a real account (Network Security > the SSL VPN login "
        "failures row lists them). Disable or rename any that match, and reset its password.",
        "Lock out repeated failures per source address: config vpn ssl settings / set login-attempt-limit 3 / "
        "set login-block-time 600 / end (the defaults are 2 attempts and 60 seconds).",
        "Accept VPN logins only from where your users are: create a Geography address for your country (Policy & "
        "Objects > Addresses > Type: Geography) or an address group of trusted sources, then config vpn ssl settings "
        "/ set source-interface \"<WAN>\" / set source-address \"<that address or group>\" / end.",
        "Block the known-bad lists before they reach the portal: Security Fabric > External Connectors > Threat "
        "Feeds > IP Address, URL https://www.spamhaus.org/drop/drop.txt (refresh 60 minutes), then a local-in policy "
        "that denies it on the WAN: config firewall local-in-policy / edit 0 / set intf \"<WAN>\" / set srcaddr "
        "\"<feed>\" / set dstaddr \"all\" / set service \"ALL\" / set schedule \"always\" / set action deny / end. "
        "If your build does not offer the feed in a local-in policy, add it to the SSL VPN settings with "
        "set source-address-negate enable instead.",
        "Require MFA for every VPN user (FortiToken, or SAML sign-in with your identity provider's MFA) and remove "
        "local VPN accounts that have none.",
        "Plan the move from SSL VPN tunnel mode to IPsec dial-up VPN: Fortinet removed SSL VPN tunnel mode from "
        "FortiOS 7.6.3, so this is needed before that upgrade anyway.",
    ],
}

VPN_SUCCESS = {
    "id": "fgt_sslvpn_success",
    "title": "Successful VPN login from a suspicious address: treat the account as compromised",
    "steps": [
        "See who is connected now: Dashboard > Network > SSL-VPN, or CLI get vpn ssl monitor. End the session of "
        "the account involved (execute vpn sslvpn del-tunnel or del-web).",
        "Disable the account and reset its password; revoke and re-issue its MFA token.",
        "Review what the session reached: FortiGate traffic logs for the VPN tunnel address, and the endpoint and AD "
        "logs of the systems it touched.",
        "Apply the SSL VPN hardening steps (lockout, source restriction, known-bad block, MFA).",
    ],
}

INBOUND_BLOCKED = {
    "id": "fgt_inbound_known_bad",
    "title": "Inbound traffic from known-bad addresses (blocked)",
    "steps": [
        "No action is needed for the blocked attempts themselves. To stop them earlier and quieten the logs, add the "
        "Spamhaus DROP list as an IP Address threat feed (Security Fabric > External Connectors) and deny it in the "
        "first WAN-to-LAN policy and in a local-in policy.",
        "Check that every service published on the WAN (VIPs, VPN, admin access) is still needed. Administrative "
        "access on the WAN interface should be off, or limited with trusted hosts.",
    ],
}

INBOUND_ALLOWED = {
    "id": "fgt_inbound_allowed",
    "title": "Traffic from a known-bad address was allowed",
    "steps": [
        "Find the policy that allowed it (the policy ID is on the event in Network Security) and the internal "
        "destination; check that host's logs for signs of exploitation around that time.",
        "Block the address or the whole known-bad list on that policy (threat feed as a deny source).",
    ],
}

OUTBOUND_BAD = {
    "id": "fgt_outbound_known_bad",
    "title": "An internal host connected to a known-bad address or site",
    "steps": [
        "Identify the internal host (source address and user on the event) and check it with the endpoint tools "
        "(Wazuh, SentinelOne) for malware or a browser extension that makes these connections.",
        "Keep the web filter and DNS filter categories for malicious, phishing and newly registered domains on block, "
        "and add the threat feed as a deny destination in the outbound policy.",
    ],
}


M365_SUCCESS = {
    "id": "m365_suspicious_signin",
    "title": "Suspicious Microsoft 365 sign-in: confirm with the user, then contain",
    "steps": [
        "Ask the account owner (by phone, not by e-mail) whether they signed in at that time, from that place. The "
        "account, address and country are in the evidence table above.",
        "If not confirmed: Entra admin center > Users > the account > Revoke sessions, then Reset password, and "
        "remove any MFA method the user does not recognise (Authentication methods). Block sign-in until done.",
        "Check what the session did: Microsoft Purview > Audit (mailbox access, new inbox rules, forwarding, file "
        "downloads) and Exchange admin center > the mailbox > forwarding and inbox rules.",
        "Check Entra admin center > Enterprise applications > Consent and permissions for apps the user consented "
        "to recently.",
    ],
}

M365_SPRAY = {
    "id": "m365_password_spray",
    "title": "Failed Microsoft 365 sign-ins against several accounts: close the gaps they target",
    "steps": [
        "Identity Security > Failed sign-ins shows each account and address; the column \"Success for the account "
        "afterwards\" tells whether any of them signed in later. Treat such an account with the suspicious sign-in "
        "steps.",
        "Require MFA for all users with Conditional Access (template \"Require multifactor authentication for all "
        "users\") and block legacy authentication (template \"Block legacy authentication\"): spraying works "
        "mostly through legacy protocols that skip MFA.",
        "Entra admin center > Protection > Authentication methods > Password protection: smart lockout threshold "
        "10, duration 60 seconds or more, and a custom banned-password list with the company and product names.",
        "If the source is abroad and you have no users there: Conditional Access > Named locations, a "
        "countries location, and a policy that blocks sign-ins from it.",
    ],
}


def for_alerts(alerts: list[Alert]) -> list[dict]:
    """The playbooks that apply to these alerts, most urgent first."""
    from .incidents import blocked
    fg = [a for a in alerts if a.source == "fortigate"]
    ms = [a for a in alerts if a.source == "m365"]
    out: list[dict] = []
    if any("authentication_success" in (a.rule_groups or []) and a.level >= 7 for a in ms):
        out.append(M365_SUCCESS)
    if len({str((a.raw or {}).get("user")).lower() for a in ms
            if "authentication_failed" in (a.rule_groups or [])}) >= 5:
        out.append(M365_SPRAY)
    if any("authentication_success" in (a.rule_groups or []) for a in fg):
        out.append(VPN_SUCCESS)
    if any(a.rule_id.startswith("fgt-vpn") and set(a.rule_groups or []) & AUTH_FAIL for a in fg):
        out.append(VPN_BRUTE_FORCE)
    ips = [a for a in fg if "ips" in (a.rule_groups or []) or "dos" in (a.rule_groups or [])]
    if any(not blocked(a) for a in ips):
        out.append(INBOUND_ALLOWED)
    if any(blocked(a) for a in ips):
        out.append(INBOUND_BLOCKED)
    if any("malicious_site" in (a.rule_groups or []) or "malware" in (a.rule_groups or []) for a in fg):
        out.append(OUTBOUND_BAD)
    return out


def for_incident(db: Session, incident_id: int) -> list[dict]:
    alerts = db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                        .where(IncidentAlert.incident_id == incident_id).limit(5000)).scalars().all()
    return for_alerts(list(alerts))
