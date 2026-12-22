# Backup Security (Veeam) through Wazuh

Veeam Backup & Replication writes every job result and every administrative action to the Windows event log
"Veeam Backup" on the backup server. The Wazuh agent on that server reads the log, the Cyber Sentinel rules on the
Wazuh server pick out the events, and Cyber Sentinel copies them through its existing read-only Wazuh connection and
shows them on the Backup Security page. Nothing is installed on the Veeam server besides the Wazuh agent it already
has, nothing is ever sent to Veeam, and it works with every Veeam licence (the Veeam REST API is not used).

Shown: the last result of every job and machine, jobs that stopped running, the configuration backup, restore tests
(SureBackup), and what an attacker does before encrypting: restore points, jobs or repositories deleted,
multi-factor authentication or four-eyes authorization switched off, and malware that Veeam found in a backup.

Not shown (Veeam does not write it to the event log): free space on repositories, and whether immutability is switched
on for a repository. A change to a repository's settings is shown.

Order: 1. Wazuh server, 2. the agent on the Veeam server, 3. check.

## 1. On the Wazuh server

### 1.1 Install the rules

Copy `deploy/backup/wazuh/cybersentinel_veeam_rules.xml` from the Cyber Sentinel server to the Wazuh server, then:

```
install -o wazuh -g wazuh -m 0660 cybersentinel_veeam_rules.xml /var/ossec/etc/rules/cybersentinel_veeam_rules.xml
```

Rule ids 119900 to 119949 are used. Check that no local rule already uses them:

```
grep -rn 'id="1199[0-4][0-9]"' /var/ossec/etc/rules/ | grep -v cybersentinel_veeam_rules.xml
```

No output means they are free.

### 1.2 Check, then restart

```
/var/ossec/bin/wazuh-analysisd -t && echo RULES-OK
```

`RULES-OK` must be printed. Then:

```
systemctl restart wazuh-manager && systemctl is-active wazuh-manager
```

Disk use on the Wazuh server: only events that match a rule are stored (job and machine results, deletions,
changes). Jobs starting, restore points being created and licence reports match only the parent rule, which is never
written to the alert index.

## 2. The Wazuh agent on the Veeam backup server

The agent must read the "Veeam Backup" event log. Do it centrally, so nothing is edited on the Veeam server:

1. Wazuh dashboard, Server management, Endpoint Groups: add a group named `veeam`.
2. Open the group, Manage agents: add the Veeam backup server's agent to it.
3. Open the group, Files, `agent.conf`, Edit: paste the block from `deploy/backup/wazuh/agent.conf` and Save.

```xml
<agent_config os="Windows">
  <localfile>
    <location>Veeam Backup</location>
    <log_format>eventchannel</log_format>
  </localfile>
</agent_config>
```

The agent picks the change up within a few minutes; it does not need a restart.

On the Veeam server you can confirm the log exists: Event Viewer, Applications and Services Logs, Veeam Backup.

## 3. Check

1. In the Veeam console, run any small job (or wait for the next scheduled one) and let it finish.
2. On the Wazuh server: `grep -c '"Veeam: ' /var/ossec/logs/alerts/alerts.json` prints a number above 0.
3. In Cyber Sentinel, the Backup Security page shows the job within two minutes.

Nothing arriving:

- On the Wazuh server, `grep -c 'Veeam Backup' /var/ossec/logs/archives/archives.json` (only if archiving is on) shows
  whether the events reach it at all. If archiving is off, check the agent instead: on the Veeam server, the file
  `C:\Program Files (x86)\ossec-agent\ossec.log` must contain a line with `Veeam Backup` after the group change.
- If events arrive but no "Veeam: ..." alert appears, send one event's text (Event Viewer, the event, General tab) so
  the rules can be matched to that Veeam version's wording.

## What raises a finding or an incident

| Event | Where it appears |
| --- | --- |
| A job failed on its last run | Alerts, finding BK-01 |
| Veeam found malware activity in a backup | Alerts, finding BK-02; opens an incident |
| Restore point, job or repository deleted; MFA or four-eyes authorization switched off; password deleted | Alerts, finding BK-03 for 3 days; a removed repository and many deleted restore points open an incident |
| No job has reported for 48 hours | Alerts, finding BK-04 |
| A job stopped running on its usual schedule | Alerts, finding BK-05 |
| The configuration backup failed | Alerts, finding BK-06 |

The ISO 27001 control A.8.13 (Information backup) on the Compliance page follows these findings.

Deleting restore points by hand as part of normal housekeeping raises BK-03. That is intended: the same action is the
first step of most ransomware attacks, so each one should be recognised by somebody.

## Remove

Delete the rules file on the Wazuh server and restart the manager; remove the `<localfile>` block from the group's
`agent.conf`.
