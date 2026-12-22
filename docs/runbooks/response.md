# Response: containment actions with human approval

Phase 3, step 1. The Response page is the approval workflow. Cyber Sentinel holds no account that can change
anything on a protected system in this step, so it carries out nothing itself.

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

## What comes next

Each later step lets Cyber Sentinel carry out one action itself, through a separate account that can do only that
one thing, created by you. The approval rules above stay the same. Planned order: SentinelOne isolation first, then
a firewall block, then disabling an account.
