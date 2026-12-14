"""Rule codes for the Alerts page: a short code, a name and a plain-language "About" for every kind of threat
(incident) and posture finding. Advice only; nothing is changed anywhere."""

THREATS = {
    "ID-01": ("Microsoft 365 account under attack",
              "Somebody is trying passwords against this account from unfamiliar places (several outside addresses "
              "or countries, a lockout, or Microsoft blocking a known-bad address). Nothing has got in yet. Without "
              "MFA, one correct guess is a full takeover.",
              ["Check that the account has MFA registered; if not, help the user register it today.",
               "If the account is a shared mailbox or service account, block its sign-in instead.",
               "Require MFA for everyone and block legacy authentication (M365 Security, the first two fixes)."]),
    "ID-02": ("Suspicious Microsoft 365 sign-in",
              "A sign-in to this account succeeded in a way that does not fit the account: after attempts on it, "
              "from a spraying address, with a Microsoft risk detection, from a new country, or by an administrator "
              "from outside the office.",
              ["Ask the user, by phone, whether it was them.",
               "If not: revoke sessions, reset the password, remove unknown MFA methods, block sign-in until done.",
               "Check the mailbox for new inbox rules and forwarding, and recent app consents."]),
    "ID-03": ("Emergency (break-glass) account used",
              "This account is kept for emergencies and should never sign in. Any attempt, failed or successful, "
              "is either an emergency nobody announced or someone who knows the account exists.",
              ["Find out who used it and why; if nobody did, treat it as an attack.",
               "Change its password and store the new one in the safe; check its sign-in logs."]),
    "ID-04": ("Password spraying against Microsoft 365",
              "One address tried passwords against many accounts in a short time, the classic way to find the one "
              "weak password.",
              ["Check the Failed sign-ins table for any account that signed in afterwards.",
               "Require MFA for all users and block legacy authentication."]),
    "ID-05": ("Microsoft 365 security alert", "A high-severity alert raised by Microsoft 365 itself.",
              ["Open the alert in the Microsoft Defender portal (link in the alert) and follow its steps."]),
    "NET-01": ("Known-bad addresses on the firewall",
               "Traffic to or from addresses on threat lists (abuse.ch, Spamhaus, MISP). Low when the firewall "
               "blocked all of it; high when something got through or an internal host connected out.",
               ["If anything got through: check the internal host it reached.",
                "Block the lists at the edge (threat feed as a deny source)."]),
    "NET-02": ("Internal host and malicious web sites",
               "An internal computer tried to reach sites rated malicious or phishing. Several sites, repeated "
               "requests or a visit that got through can mean a click on a phishing link or malware calling home.",
               ["Check the computer with the endpoint tools (Wazuh, SentinelOne).",
                "Ask the user what they were doing at that time."]),
    "NET-03": ("Firewall detection", "A serious detection logged by the FortiGate (IPS, antivirus or a login).",
               ["Open the events below; check the internal host involved."]),
    "NET-04": ("Network detection (Clear NDR)", "A serious Suricata detection on the network sensor.",
               ["Check the source and destination hosts in the events below."]),
    "NET-11": ("TOR hidden-service lookups (Clear NDR)", "A computer looked up .onion names: TOR software or malware "
               "hiding its control server behind TOR.", ["Find and remove the program; scan the host."]),
    "NET-12": ("Dynamic DNS lookups (Clear NDR)", "A computer keeps looking up dynamic DNS names, a common way for "
               "malware and remote-access tools to find their control server.",
               ["Find the program making the lookups; allow it only if it is a known business service."]),
    "NET-13": ("Programs copied over file sharing (Clear NDR)", "A computer opened executables, scripts or DLLs on "
               "other computers over SMB: software deployment, or an attacker spreading tools.",
               ["Confirm with IT; if unexplained, isolate the host and investigate.",
                "Block SMB between workstations on the firewall."]),
    "NET-14": ("External IP address lookups (Clear NDR)", "A computer asked a web service for its public IP "
               "address; malware does this, so do many normal programs.", ["Check the host if other findings exist."]),
    "NET-15": ("AI service use (Clear NDR)", "A computer contacts AI services (for example the OpenAI API).",
               ["Confirm the use is approved and that no confidential data is sent."]),
    "NET-16": ("Abused top-level domains (Clear NDR)", "Lookups of domains under top-level domains that are widely "
               "abused (.cc, .to, .icu ...).", ["Check the names; block them if they are not business sites."]),
    "NET-17": ("Possible lateral movement (Clear NDR)", "An internal computer sent remote commands (encoded "
               "PowerShell, PsExec, service control) or program files to other internal computers over the network: "
               "how attackers and ransomware spread after the first computer.",
               ["Check the source computer with SentinelOne now: processes that started the connections, and who "
                "was logged on.",
                "Ask IT whether this computer runs admin tools or software deployment to the listed computers.",
                "If not explained: isolate the source computer and check the destination computers."]),
    "EP-01": ("Endpoint alert (Wazuh level 12+)", "A Wazuh rule at its highest levels fired on this host.",
              ["Read the alerts below; check the host's recent logins, processes and changes."]),
    "EP-02": ("Password spraying across hosts", "Sign-in failures from one address on three or more hosts.",
              ["Find the source address; block it if it is not a known scanner."]),
    "EP-03": ("Attack chain on one host", "Three or more ATT&CK tactics on one host within an hour.",
              ["Treat the host as possibly compromised: isolate it if you can and investigate."]),
    "EP-04": ("Same alert on several hosts", "The same serious rule fired on three or more hosts in 30 minutes.",
              ["Check whether a change or a spreading threat explains it."]),
    "EP-05": ("SentinelOne threat", "SentinelOne reported a threat or a detection-rule alert on this endpoint (every "
              "SentinelOne detection opens an incident, high at least; critical when malicious and not mitigated).",
              ["Open the threat in the SentinelOne console; mitigate or isolate the endpoint.",
               "Confirm the verdict (true or false positive) in the console so it is not raised again."]),
    "EP-06": ("Computer in use without SentinelOne", "An Active Directory computer that logged on in the last 30 "
              "days, or a host with a Wazuh agent seen in that time, has no SentinelOne agent.",
              ["Install the SentinelOne agent, or disable the computer object if it is no longer used."]),
    "EP-13": ("Suspicious program activity (Sysmon)",
              "Sysmon recorded something on this Windows computer that attackers do and normal work rarely does: an "
              "Office document starting PowerShell or a command shell, an encoded or downloading PowerShell command, "
              "a program reading the memory of LSASS (where Windows keeps passwords), backups or shadow copies being "
              "deleted, security tools being switched off, a new administrator, or a program set to start at "
              "sign-in from a user folder. The alerts below show the program and its command line.",
              ["Read the command line in the alerts: does an IT tool or a known script explain it?",
               "If not: isolate the computer in SentinelOne and look at the process tree there (Deep Visibility).",
               "For LSASS access or a new administrator: assume passwords on this computer are stolen; reset the "
               "accounts that signed in to it, starting with administrators.",
               "For backup deletion: treat it as ransomware starting; isolate first, investigate second."]),
    "EP-14": ("Windows computer without Sysmon",
              "Once Sysmon is rolled out, every Windows computer with a Wazuh agent should run it and Wazuh should "
              "read its log. Without it, which program did what on that computer is not recorded.",
              ["Check that the computer gets the Sysmon Group Policy or Intune app.",
               "If Sysmon runs but Wazuh does not read it, put the agent in the Sysmon agent group."]),
    "VU-01": ("Actively exploited vulnerability", "A host has a vulnerability that CISA lists as exploited in real "
              "attacks (Known Exploited Vulnerabilities catalogue). These are the ones to patch first.",
              ["Update the affected package on every listed host (Vulnerabilities page).",
               "If no patch is possible yet, restrict or isolate the vulnerable service."]),
    "VU-02": ("Critical vulnerabilities", "Hosts have critical vulnerabilities that are not (yet) known to be "
              "exploited in the wild.",
              ["Apply the latest updates on the affected hosts (Vulnerabilities page, by host)."]),
}


def about(code: str | None) -> dict | None:
    if not code or code not in THREATS:
        return None
    name, text, steps = THREATS[code]
    return {"code": code, "name": name, "about": text, "steps": steps}
