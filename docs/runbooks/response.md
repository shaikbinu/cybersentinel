# Response: containment actions with human approval

Phase 3. The Response page is the approval workflow. An approved action is carried out by hand and recorded, with
one exception that is off until you switch it on: isolating a computer through SentinelOne (see below).

## How a request moves

| State | Meaning | Who moves it on |
| --- | --- | --- |
| Waiting for approval | One person asked and gave the reason | An approver approves or rejects; the requester may withdraw |
| Approved | Approved with a fresh authentication code | Someone does it by hand, then records what was done |
| Carried out | The action is in force | Someone undoes it by hand, then records that |
| Undone, Rejected, Withdrawn, Expired | Closed | Nobody: ask again if it is still needed |

## Rules

1. Asking needs the permission `response.request` (SOC Analyst, SOC Lead, Customer Administrator, Customer
   Security Analyst). Approving and rejecting need `response.approve` (SOC Lead, Customer Administrator).
2. Approving needs a fresh code from the approver's authenticator app. The code used to sign in is not accepted.
3. The person who asked cannot approve their own request when at least two enabled users can approve. With a
   single approver that person may approve their own request; the request and the audit log record it. Give a
   second person the SOC Lead role to require two people.
4. A request nobody decides within 24 hours expires. An old approval must not fire on a changed situation.
5. The same action on the same target cannot be asked twice while the first request is waiting or approved.
6. Every step is written to the audit log (actions starting with `response.`), including a wrong code and a
   refused approval.

## Actions in this step

| Action | System | By hand | Undo |
| --- | --- | --- | --- |
| Isolate a computer from the network | SentinelOne | Sentinels, select the endpoint, Actions, Disconnect from network | Actions, Reconnect to network |
| Block an address on the firewall | Firewall | Add the address to the blocked-address group of the deny policy | Remove it from the group |
| Disable a user account | Active Directory or Microsoft 365 | Disable the account; for a cloud account block sign-in and revoke sessions | Enable it again |

## Isolation carried out by Cyber Sentinel (step 2)

Off until you switch it on. When it is on, an approved "Isolate a computer" request is sent to SentinelOne by the
SentinelOne connector (container `cs-s1`) within about a minute, and reconnecting works the same way.

### Switching it on

1. In the SentinelOne console create a role that can disconnect and reconnect endpoints and view endpoints, and
   nothing else (Settings, Users, Roles). Create a second service user with that role (Settings, Users, Service
   Users) and copy its API token. Do not reuse or widen the Viewer user that reads threats.
2. In Cyber Sentinel open Integrations, SentinelOne. Paste the token into "Response API token" and save.
3. Set "Isolation by Cyber Sentinel" to on and save. This asks for an authentication code and is audited.
4. Run Test. The result should end with "Response token accepted: isolation by Cyber Sentinel is on."

To switch it off again set "Isolation by Cyber Sentinel" to off. Nothing is sent from that moment, also not for
requests that were already approved.

### Safeguards

- Only two requests can ever be sent: disconnect from network, and reconnect. Each names exactly one agent.
- The request must have been approved on the Response page with a fresh code, by the same rules as above.
- The computer name must match exactly one SentinelOne agent. With none or several, the request stays by hand,
  and the page says so before anyone approves.
- The connector acts only within 30 minutes of the approval. After that the request fails and needs a new approval.
- At most 10 such approvals an hour.
- A failed attempt is never repeated on its own: an approver approves again, or someone does it by hand.
- Reconnecting needs an approver and a fresh code. If it fails, the computer stays isolated and the page says why.
- Audit actions: `response.disconnect` and `response.connect` (actor `cybersentinel`), `response.retried`,
  `response.reconnect_approved`, `integration.response_isolation_changed`.

## What comes next

Each later step lets Cyber Sentinel carry out one more action itself, through a separate account that can do only
that one thing, created by you. Planned: a firewall block, then disabling an account.
