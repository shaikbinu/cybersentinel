# Backup Security (Veeam) through Wazuh

Veeam Backup & Replication writes every job result and every administrative action to the Windows event log
"Veeam Backup" on the backup server. The Wazuh agent on that server reads the log, the Cyber Sentinel rules on the
Wazuh server pick out the events, and Cyber Sentinel copies them through its existing read-only Wazuh connection and
shows them on the Backup Security page. Nothing is installed on the Veeam server besides the Wazuh agent it already
has, nothing is sent to Veeam for this part, and it works with every Veeam licence.

Shown: the last result of every job and machine, jobs that stopped running, the configuration backup, restore tests
(SureBackup), and what an attacker does before encrypting: restore points, jobs or repositories deleted,
multi-factor authentication or four-eyes authorization switched off, and malware that Veeam found in a backup.

Veeam does not write two things to the event log: free space on repositories, and whether immutability is switched
on for a repository. Those are read by the optional Veeam connector (section 4), through the Veeam REST API with a
read-only account. It needs Veeam 12 or later with an Enterprise Plus or Veeam Universal Licence.

Order: 1. Wazuh server, 2. the agent on the Veeam server, 3. check, 4. (optional) repositories.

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

## 4. Repositories: free space and immutability (Veeam connector)

The connector `cs-veeam` signs in to the Veeam REST API and then only reads the repository lists. It runs in its own
container with a fixed address; the server firewall lets it open TCP only to the Veeam address and port set on the
Integrations page.

### 4.1 On the Veeam server

1. Create an account for Cyber Sentinel only (a local Windows user on the backup server, or a domain user), with a
   long random password. It needs no Windows administrator rights.
2. Veeam console, main menu, Users and Roles, Add: that account, role **Veeam Backup Viewer** only. This role can
   read and cannot change, start or delete anything.
3. If multi-factor authentication is on in Veeam: edit the account in Users and Roles and tick "This is a service
   account". The REST API cannot answer an MFA prompt.
4. The service "Veeam Backup Server RESTful API Service" must be running (it is by default, on TCP 9419).

### 4.2 Network

The Cyber Sentinel server must reach the Veeam server on TCP 9419. If they are in different networks, allow on the
firewall between them: source the Cyber Sentinel server, destination the Veeam server, TCP 9419. Also allow it in
Windows Firewall on the Veeam server if the rule Veeam created does not cover that source.

Check from the Cyber Sentinel server (replace the address):

```
timeout 5 bash -c '</dev/tcp/172.16.60.100/9419' && echo OPEN || echo CLOSED
```

### 4.3 On the Cyber Sentinel server

Once, as root (asks for an OpenBao administrator login):

```
deploy/steps/40-veeam.sh
```

### 4.4 In the console

1. Integrations, Veeam Backup & Replication, Edit: enter the Veeam server's address and save. This asks for your
   authentication code. The server firewall follows within a minute.
2. Test: the card shows the fingerprint of the certificate the Veeam server presents. Compare it with the Veeam
   server (Veeam console, main menu, Options, Security, the certificate's thumbprint is SHA-1; to compare SHA-256,
   open `https://<address>:9419` in a browser and view the certificate), then Trust.
3. Enter the account and its password, save, and switch the integration on.
4. Test again: "Connected ... read-only", with the number of repositories and how many have immutability on.

The Backup Security page then shows the Repositories table, refreshed every five minutes.

Server name and Veeam version are not shown with a Viewer account: Veeam answers that request to administrators
only. That is expected; do not raise the role for it.

## What raises a finding or an incident

| Event | Where it appears |
| --- | --- |
| A job failed on its last run | Alerts, finding BK-01 |
| Veeam found malware activity in a backup | Alerts, finding BK-02; opens an incident |
| Restore point, job or repository deleted by a person; MFA or four-eyes authorization switched off; password deleted | Alerts, finding BK-03 for 3 days; a removed repository, or ten restore points deleted by a person in ten minutes, opens an incident |
| Restore points removed by Veeam itself under a job's retention (user SYSTEM) | Kept as a record only; 100 or more in ten minutes opens an incident |
| No job has reported for 48 hours | Alerts, finding BK-04 |
| A job stopped running on its usual schedule | Alerts, finding BK-05 |
| The configuration backup failed | Alerts, finding BK-06 |
| A repository has less than 10% free space (high below 5%) | Alerts, finding BK-07 (Veeam connector) |
| No repository has immutability switched on | Alerts, finding BK-08 (Veeam connector) |

BK-08 looks at repositories only. Tape and other offline copies are not repositories: if those are your protected
copy, accept the finding with that reason.

The ISO 27001 control A.8.13 (Information backup) on the Compliance page follows these findings.

Deleting restore points by hand as part of normal housekeeping raises BK-03. That is intended: the same action is the
first step of most ransomware attacks, so each one should be recognised by somebody.

Retention is different. Once a job has as many restore points as its retention allows, Veeam removes the oldest
after every run and writes the same event with user SYSTEM. That is routine and raises nothing. A script run as
SYSTEM on the backup server would be written the same way, so 100 removals by SYSTEM in ten minutes still open an
incident. If a normal night comes close to 100 (many machines in one job, or a short retention after a long one),
raise `frequency` in rule 119941 in the rules file and install it again.

## Update the rules

After a change to `cybersentinel_veeam_rules.xml`: copy the file to the Wazuh server and repeat 1.1 (the `install`
line) and 1.2 (check, then restart). Alerts already stored keep the rule they were stored with; Cyber Sentinel reads
removals by SYSTEM stored under the older rules as retention as well.

## Remove

Delete the rules file on the Wazuh server and restart the manager; remove the `<localfile>` block from the group's
`agent.conf`. Veeam connector: switch the integration off on the Integrations page and remove the account in Veeam,
Users and Roles.
