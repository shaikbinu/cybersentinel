# Sysmon rollout (Windows process monitoring)

Sysmon is a free Microsoft Sysinternals service. On each Windows computer it records which program started which,
with the full command line, which program opened the memory of LSASS (where Windows keeps passwords), files dropped
in Startup folders and changes to the Run keys. The Wazuh agent forwards these events, the Cyber Sentinel rules on
the Wazuh server turn the suspicious ones into alerts, and Cyber Sentinel opens one incident per computer (EP-13).

Sysmon helps only on computers with a **Wazuh agent**: that is the path its events take to the SOC. Computers with
SentinelOne only are not covered by this (SentinelOne has its own process history, Deep Visibility).

Nothing in this rollout is done by Cyber Sentinel: it has read-only access to Wazuh. Each step below is done by IT
on the Wazuh server, in Group Policy or in Intune. Files: `deploy/sysmon/` in the repository.

| File | Where it goes |
|---|---|
| `wazuh/cybersentinel_sysmon_rules.xml` | Wazuh server, `/var/ossec/etc/rules/` |
| `wazuh/agent.conf` | Wazuh dashboard, agent group configuration |
| `cybersentinel-sysmon.xml` | With Sysmon64.exe, on each Windows computer (by GPO or Intune) |
| `install-sysmon.ps1` | GPO computer startup script, or the Intune Win32 app install command |

## Order

Do the steps in this order and **start with a pilot of 2 or 3 computers** (one of them an IT admin's), for a week,
before the whole estate. The Wazuh rules and the agent group come first, so the first Sysmon events are already
evaluated.

## 1. Wazuh server: the Cyber Sentinel rules

On the Wazuh server (as root):

```bash
cp cybersentinel_sysmon_rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/cybersentinel_sysmon_rules.xml
chmod 660 /var/ossec/etc/rules/cybersentinel_sysmon_rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

`wazuh-analysisd -t` checks the rules before the restart; if it prints an error, do not restart, send the error to
the SOC. Rule ids 119800 to 119849 must be free: `grep -rl 'id="1198[0-4][0-9]"' /var/ossec/etc/rules/ /var/ossec/ruleset/rules/`
should list only this file, and `wazuh-analysisd -t` must print no "duplicated" warning for them.

## 2. Check that the rules loaded

```bash
grep -c '<rule id="1198' /var/ossec/etc/rules/cybersentinel_sysmon_rules.xml
systemctl is-active wazuh-manager
```

The first line should print **14** and the second **active**.

Do not test these rules with `wazuh-logtest`: it reads a pasted event as plain JSON, not as a Windows event log
record, so no Windows or Sysmon rule (Wazuh's or these) can match there, and an unrelated rule answers instead.
The real test is the end-to-end check on a pilot computer in step 5.

## 3. Wazuh agent group: read the Sysmon log

Wazuh dashboard > **Server management > Endpoint Groups** > the group of the Windows agents (or a new group
`windows-sysmon` for the pilot, with the pilot agents added to it) > **Files** > `agent.conf` > **Edit**: add the
`<agent_config os="Windows">` block from `wazuh/agent.conf`, **Save**. The agents pick it up within a few minutes.

## 4. Sysmon on the computers

Download Sysmon from Microsoft (https://learn.microsoft.com/sysinternals/downloads/sysmon, Sysmon 15 or later) on an
admin workstation, unzip it and keep **Sysmon64.exe** only. `install-sysmon.ps1` refuses a file that is not signed by
Microsoft.

### Option A: Group Policy (domain computers)

1. Group Policy Management > create a GPO **CS Sysmon**, linked to the OU of the pilot computers first.
2. Edit > Computer Configuration > Policies > Windows Settings > Scripts (Startup/Shutdown) > **Startup** >
   **PowerShell Scripts** tab > Show Files: copy `install-sysmon.ps1`, `Sysmon64.exe` and
   `cybersentinel-sysmon.xml` into the folder that opens. Back in the dialog: Add > `install-sysmon.ps1`.
3. If your domain enforces `AllSigned` for PowerShell, sign the script with your code-signing certificate first.
4. The computers install Sysmon at their next restart (`gpupdate /force` and a restart to test). The script also
   updates the configuration at every start when `cybersentinel-sysmon.xml` changes.

### Option B: Intune (Win32 app)

1. Put `install-sysmon.ps1`, `Sysmon64.exe` and `cybersentinel-sysmon.xml` in one folder and package it with the
   Microsoft Win32 Content Prep Tool: `IntuneWinAppUtil.exe -c <folder> -s install-sysmon.ps1 -o <output>`.
2. Intune admin center > Apps > Windows > Add > **Windows app (Win32)**, upload the `.intunewin` file.
3. Install command: `%SystemRoot%\sysnative\WindowsPowerShell\v1.0\powershell.exe -ExecutionPolicy Bypass -NoProfile -File install-sysmon.ps1`
   Uninstall command: `%SystemRoot%\Sysmon64.exe -u` . Install behaviour: **System**.
4. Detection rule: Manual > **File**: path `%SystemRoot%`, file `Sysmon64.exe`, "File or folder exists".
5. Assign as **Required** to a pilot device group first.

Each computer writes what happened to `C:\Windows\Temp\cybersentinel-sysmon.log`.

## 5. Check in Cyber Sentinel

Endpoint Security page > **Sysmon (Windows process monitoring)**. The check runs every 6 hours, so the pilot
computers appear after the next check:

- **Running, collected**: done.
- **Running, Wazuh does not read the log**: the agent is not in the group of step 3.
- **Not running**: the GPO or the Intune app has not reached the computer (or the install failed: see its log).

Once Sysmon runs on one computer, every other Windows computer with a Wazuh agent that does not run it becomes a
medium finding on Alerts (EP-14), so the rest of the rollout is tracked there.

To see a detection end to end on a pilot computer (harmless; it prints the date):

```powershell
powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==
```

Within a few minutes Wazuh dashboard > **Threat Hunting** (or Discover) with the filter `rule.id:119802` shows the
alert "PowerShell ran an encoded (hidden) command", and in Cyber Sentinel an incident "PowerShell ran an encoded
(hidden) command on <computer>" (EP-13) opens. Close it as a false positive with the note "Sysmon pilot test".
If Wazuh shows the event under a Wazuh rule instead (an id in the 92000s), the Wazuh built-in Sysmon rule won: send
the alert to the SOC so the rule can be adjusted.

## Volume

Process starts are the bulk: typically a few thousand events a day per workstation and more on busy servers. Wazuh
stores only the events that match a rule (the detections and the heartbeat), so the Wazuh index does not grow with
every process start. If a computer runs software that starts many processes (build servers, some backup tools),
add its program folder to the `ProcessCreate` exclude list in `cybersentinel-sysmon.xml`.

## Removal

`Sysmon64.exe -u` on a computer (or the Intune uninstall), then remove the GPO or the app assignment. Remove the
rules file from `/var/ossec/etc/rules/` and restart the Wazuh manager to stop the detections.
