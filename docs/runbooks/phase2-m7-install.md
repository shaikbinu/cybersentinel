# Phase 2 module 7: Active Directory security assessment

A read-only assessment of the domain, run by the cs-ad collector. Needs modules 1 to 6 and the Integrations page
deployed, and OpenBao unsealed.

## 1. Service account (AD administrator)

Create a dedicated account, for example `svc-cybersentinel`:

- member of **Domain Users only**; no administrator, operator or other privileged group;
- **Account is sensitive and cannot be delegated** ticked; password never shared, 25+ random characters;
- logon restricted: deny "Log on locally" and "Log on through Remote Desktop Services" by GPO (or "Log On To"
  limited to a non-existent workstation); it only needs LDAP binds;
- no extra permissions: reading users, computers, groups, the password policy and trusts is allowed for every
  authenticated user by default. Do **not** grant "Replicating Directory Changes" (DCSync) or LAPS read rights.

The domain controllers need a certificate for LDAPS (TCP 636; the "Domain Controller" or "Kerberos Authentication"
template from an enterprise CA, or any server certificate). Without one, choose StartTLS on 389, which also needs
a certificate. Plain LDAP without TLS is never used.

**Proof of concept without a DC certificate:** choose connection `ldap` on the card. Nothing is changed on the DCs.
The account signs in with NTLM (its password is not sent), but the directory data is not encrypted on the LAN, so
use it only with the Domain Users account above. If the test says the DC "requires LDAP signing", plain LDAP is not
possible on that DC and a certificate is needed.

## 2. Deploy step 36 (once, on VM2 as root)

```bash
cd /opt/cybersentinel/src && git pull && deploy/steps/36-ad.sh
```

It asks for the OpenBao administrator login (step 34: creates the `cs-ad` AppRole), then rebuilds and starts the
application with the collector (step 30). It also installs `cs-firewall-sync`, a root timer that copies the domain
controller addresses set in the console into the firewall every minute.

What the firewall allows: from the collector container 172.31.10.21 to the domain controllers set in the console
(private IPv4 only, at most 4), TCP 636 and TCP 389. No other host or port, no internet, nothing new towards VM2.
Changing the domain controllers later is done in the console only.

## 3. Console: Integrations, Active Directory, Edit

1. Settings: domain controllers `172.16.30.20, 172.16.30.40`, domain name, connection. Save: the console asks for
   your authentication code because the firewall follows this list. Within a minute the card shows
   "Firewall: the collector may reach ...".
2. Credentials: the service account (`svc-cybersentinel@<domain>`) and its password. Save. They go to OpenBao
   and are never shown again.
3. Test connection (with `ldap` there is no certificate step: it signs in directly). With ldaps, the first test shows each DC's certificate fingerprint. Compare on each DC (PowerShell):
   `Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { $_.Subject; $_.GetCertHashString('SHA256') }`
   then **Trust these certificates**. Test again: it should say "Signed in to ... read-only".
4. The first assessment starts within a minute. Results: **Active Directory** and **Password Audit** pages.

## 4. Checks

```bash
deploy/verify/phase2-m7-checks.sh
```

The last two checks (test passed, assessment completed) pass after step 3.

## 5. Deep assessment (on demand)

After `git pull` and `deploy/steps/30-app.sh` (migration 0015 runs by itself), an administrator opens
**Active Directory**, scrolls to **Deep assessment (on demand)**, clicks **Run deep assessment**, reads the scope,
enters a current authenticator code and starts it. It uses the same read-only account; no extra rights, ports or
scripts on the DCs. The result appears in the same section within a few minutes; **Print or save as PDF** gives
the report.
