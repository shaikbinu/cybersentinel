# ADR 0008: Incidents (module 3)

Status: accepted, 4 Dec 2026 (policy agreed with SB)

## Decision

- An incident is opened automatically only by a single Wazuh alert at level 12 or above (`CS_INCIDENT_MIN_LEVEL`)
  or by a correlation rule:
  - **Password spraying**: authentication failures from one source address on 3+ hosts within 30 minutes.
  - **Attack chain**: 3+ different MITRE ATT&CK tactics on one host within an hour (critical at 4+).
  - **Spread**: the same level 10+ rule on 3+ hosts within 30 minutes.
- Suppressed alerts (noise policy, ADR 0007 addendum) never open or join an incident.
- The engine runs inside the Wazuh connector after each poll that brought new alerts. It looks at the last
  2 hours (`CS_INCIDENT_LOOKBACK_HOURS`), so a run is idempotent. An alert belongs to at most one incident.
  Repeats of the same finding (same rule and host) join the open incident for up to 24 hours. A closed incident
  is never reopened: a new occurrence opens a new one.
- Analysts (`incidents.write`) set status (new, acknowledged, investigating, resolved, false positive), take
  ownership and add notes. Closing requires a resolution note. Every change is in the audit log.

## Why

SB wants only genuine alerts: confirmed malicious, or needing an administrator. Level 12+ is Wazuh's "high
importance" band. The correlation rules catch lower-level alerts that matter only in combination.
