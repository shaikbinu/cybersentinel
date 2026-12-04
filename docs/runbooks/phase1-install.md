# Phase 1 install runbook — VM2 (172.16.30.195)

Starts on a fresh Ubuntu Server 24.04 VM2 with two disks: the OS disk (500 GB, root LVM, also holds
`/opt/cybersentinel`) and an empty 1 TB data disk for `/data`. VM2 needs internet access for apt, Docker
Hub and GitHub. Commands are written for a root shell (`sudo -i`); prefix them with `sudo` otherwise.
Steps 1 to 9 prepare the host; steps 10 to 27 install Cyber Sentinel.

**Address change (3 Dec 2026):** VM2 is now **172.16.30.195** (was 172.16.30.190). Before step 10, make
sure the DNS record `cybersentinel.tsh.ae` is an A record pointing to `172.16.30.195`
(`dig +short cybersentinel.tsh.ae` must print `172.16.30.195`). The `*.tsh.ae` wildcard certificate covers
the name, not the IP, so it does not change. If you already ran steps 11 to 19 with the old address, see
"Changing VM2's IP address after install" at the end.

Run every command on VM2 as root (`sudo -i` as `csadmin`). Each step ends with a **Check**; do not continue until it
passes. Every script can be re-run safely.

---

## Step 1 — OS update

```bash
apt-get update && apt-get -y full-upgrade
reboot
```

## Step 2 — Time zone (Dubai) and time sync

```bash
timedatectl set-timezone Asia/Dubai
apt-get install -y chrony
systemctl enable --now chrony
```
**Check:** `timedatectl` shows `Asia/Dubai (+04, +0400)` and `chronyc tracking` shows
`Leap status     : Normal`. Containers keep UTC internally (standard for logs and OpenSearch); the console
shows times in Dubai time.

## Step 3 — Data disk

`/opt/cybersentinel` stays on the root volume. The empty 1 TB disk (`sdb`, no partitions) becomes `/data`.
`mkfs` erases the disk, so check the name first.

```bash
lsblk -o NAME,SIZE,TYPE,MOUNTPOINT        # sdb = 1T, no children
apt-get install -y xfsprogs
mkfs.xfs -f -L csdata /dev/sdb
mkdir -p /data /opt/cybersentinel
echo 'LABEL=csdata /data xfs defaults,noatime 0 2' >> /etc/fstab
systemctl daemon-reload && mount -a
```
**Check:** `df -h / /data` shows about 490 GB on `/` and 1 TB on `/data`.

## Step 4 — Admin user and SSH hardening

Root login over SSH is turned off, so create a named admin user first and log in as that user with an
SSH key before you apply the hardening.

```bash
adduser csadmin                           # set a strong password
usermod -aG sudo csadmin
```
From your workstation: `ssh-copy-id csadmin@172.16.30.195`, then open a second session with
`ssh csadmin@172.16.30.195` and `sudo -i`. Only when that works, on VM2:

```bash
printf '%s\n' 'PermitRootLogin no' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' \
  'X11Forwarding no' 'MaxAuthTries 3' > /etc/ssh/sshd_config.d/10-cybersentinel.conf
sshd -t && systemctl reload ssh
```
**Check:** a **new** `ssh csadmin@172.16.30.195` session works before you close the old ones.

## Step 5 — Automatic security updates, audit, fail2ban

```bash
apt-get install -y unattended-upgrades auditd fail2ban
dpkg-reconfigure -f noninteractive unattended-upgrades
systemctl enable --now auditd fail2ban
# Never ban the admin networks (LAN and VPN), so a few failed logins cannot lock admins out
printf '[DEFAULT]\nignoreip = 127.0.0.1/8 172.16.30.0/24 10.212.133.0/24\n' > /etc/fail2ban/jail.d/10-cybersentinel.local
systemctl restart fail2ban
```

## Step 6 — Host firewall (UFW)

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow from 172.16.30.0/24 to any port 22 proto tcp comment 'SSH from admin LAN'
ufw allow from 10.212.133.0/24 to any port 22 proto tcp comment 'SSH from admin VPN'
ufw --force enable
```
Ports 80/443 are published by Docker, which bypasses UFW; step 14 restricts them with nftables.

## Step 7 — Kernel settings for OpenSearch and Valkey

```bash
printf '%s\n' 'vm.max_map_count=262144' 'vm.overcommit_memory=1' > /etc/sysctl.d/90-cybersentinel.conf
sysctl --system
```

## Step 8 — Docker CE with its data on /data

```bash
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" | tee /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
mkdir -p /etc/docker /data/docker
echo '{ "data-root": "/data/docker", "log-driver": "local", "log-opts": { "max-size": "20m", "max-file": "5" } }' | tee /etc/docker/daemon.json
systemctl restart docker
usermod -aG docker csadmin
```
**Check:** `docker info -f '{{.DockerRootDir}}'` prints `/data/docker`.

## Step 9 — Certificate, DNS and internet reachability

From your workstation, copy the tsh.ae wildcard certificate (full chain: server certificate first, then
the intermediate CA) and its key:

```bash
scp wildcard.tsh.ae.crt wildcard.tsh.ae.key csadmin@172.16.30.195:/tmp/
```

On VM2:

```bash
install -d -m 0700 /opt/cybersentinel/certs
install -m 0644 /tmp/wildcard.tsh.ae.crt /opt/cybersentinel/certs/
install -m 0600 /tmp/wildcard.tsh.ae.key /opt/cybersentinel/certs/
rm -f /tmp/wildcard.tsh.ae.crt /tmp/wildcard.tsh.ae.key
dig +short cybersentinel.tsh.ae                        # must print 172.16.30.195
curl -sI https://github.com | head -1                  # internet for GitHub, Docker Hub, apt
curl -sI https://registry-1.docker.io/v2/ | head -1
```

---

## Step 10 — Get the code onto VM2

```bash
sudo apt-get install -y git
sudo git clone -b phase1-infrastructure https://github.com/shaikbinu/cybersentinel.git /opt/cybersentinel/src
cd /opt/cybersentinel/src
```

To pick up later fixes: `cd /opt/cybersentinel/src && sudo git pull`.

If the repository is private, GitHub asks for a username and a **personal access token** (fine-grained,
read-only "Contents: Read" on this repository only) as the password. Alternative without GitHub access from VM2:
copy the release bundle `cybersentinel-phase1.tar.gz` with `scp` and run
`sudo mkdir -p /opt/cybersentinel/src && sudo tar -xzf cybersentinel-phase1.tar.gz -C /opt/cybersentinel/src`.

**Check**
```bash
ls /opt/cybersentinel/src/deploy/steps
```
You see `12-preflight.sh` through `23-restore-test.sh`.

---

## Step 11 — Site configuration

```bash
ip -br addr            # note the interface name that has 172.16.30.195, e.g. ens160
sudo install -d -m 0755 /etc/cybersentinel
sudo install -m 0600 /opt/cybersentinel/src/deploy/site.env.example /etc/cybersentinel/site.env
sudo nano /etc/cybersentinel/site.env
```

Set at least:

| Variable | Value |
| --- | --- |
| `CS_HOST_IP` | `172.16.30.195` (already the default; must match the address on `CS_LAN_IF`) |
| `CS_LAN_IF` | interface name from `ip -br addr` |
| `CS_USER_NETS` | networks allowed to open the console, e.g. `172.16.30.0/24` |
| `CS_ADMIN_NETS` | networks allowed to open Grafana |
| `CS_SMTP_HOST`, `CS_SMTP_PORT`, `CS_SMTP_FROM`, `CS_ALERT_TO` | mail relay and alert mailbox; leave `NONE` to set later (see "Alert email later") |
| `CS_OLLAMA_VERSION` | pinned in the example (`0.40.16`); leave as is |
| `CS_OLLAMA_CPUS` | e.g. `16-23` on a 24 vCPU VM (leaves 0-15 for the platform) |
| `CS_RESTIC_REPOSITORY` | leave `NONE` until an offsite target exists |

**Check**
```bash
sudo grep -n CHANGE_ME /etc/cybersentinel/site.env || echo "all values set"
```

---

## Step 12 — Preflight

```bash
cd /opt/cybersentinel/src
sudo deploy/steps/12-preflight.sh
```

Confirms base steps 1 to 9, checks that the certificate matches its key, covers
`cybersentinel.tsh.ae` and is a full chain, installs helper packages (`gettext-base`, `apache2-utils`,
`jq`, `curl`, `restic`) and creates `/opt/cybersentinel/{config,backup,secrets,pki}`.

**Check:** ends with `[ok] preflight passed`. Warnings about Wazuh reachability can wait until phase 3.
If it says the certificate is not a full chain, append the intermediate CA certificate(s) to
`wildcard.tsh.ae.crt` (server certificate first) and re-run.

---

## Step 13 — Docker zone networks

```bash
sudo deploy/steps/13-networks.sh
```

Creates `cs_edge` (172.31.10.0/24), `cs_app` (172.31.20.0/24, internal), `cs_data` (172.31.30.0/24,
internal), `cs_ai` (172.31.40.0/24, internal), `cs_ai_stage` (172.31.41.0/24, internal),
`cs_mgmt` (172.31.50.0/24, internal).

**Check**
```bash
docker network ls --filter name=cs_
ip -br addr show cs-ai cs-mgmt
```
Six networks; `cs-ai` has `172.31.40.1`, `cs-mgmt` has `172.31.50.1`.

---

## Step 14 — Firewall for Docker traffic

UFW cannot see traffic to Docker-published ports, so this step adds an nftables table `cs_guard`
(console ports only from `CS_USER_NETS`; only the Squid proxy may leave the edge network) and two UFW
rules (Ollama only from the future AI Gateway; node-exporter only from the management zone).

```bash
sudo deploy/steps/14-firewall.sh
```

**Check**
```bash
sudo nft list table inet cs_guard
sudo ufw status numbered
systemctl is-enabled cs-guard
```

---

## Step 15 — Service passwords and internal certificates

```bash
sudo deploy/steps/15-secrets-certs.sh
```

Generates random passwords in `/opt/cybersentinel/secrets` and an internal CA with TLS certificates for
OpenBao, PostgreSQL, OpenSearch, NATS and Valkey in `/opt/cybersentinel/pki`. Both directories are
root-only (0700). Nothing secret is printed.

**Check**
```bash
sudo ls -l /opt/cybersentinel/secrets /opt/cybersentinel/pki
sudo openssl verify -CAfile /opt/cybersentinel/pki/ca.crt /opt/cybersentinel/pki/*/tls.crt
```
Every certificate shows `OK`.

---

## Step 16 — Render configuration

```bash
sudo deploy/steps/16-render-config.sh
```

**Check**
```bash
sudo ls -R /opt/cybersentinel/config | head -40
sudo grep -c '\${' /opt/cybersentinel/config/nginx/cybersentinel.conf   # must print 0
```

---

## Step 17 — Data services

Pulls images, builds the PostgreSQL image (pgvector + pgBackRest), starts OpenBao, PostgreSQL,
OpenSearch, NATS JetStream and Valkey, creates the `cybersentinel` database with pgvector, and takes
the first PostgreSQL backup. Takes 5 to 10 minutes.

```bash
sudo deploy/steps/17-data-services.sh
```

**Check**
```bash
docker ps --format 'table {{.Names}}\t{{.Status}}' | grep -E 'openbao|postgres|opensearch|nats|valkey'
```
All five show `(healthy)`. If OpenSearch stays unhealthy, run `docker logs cs-opensearch | tail -50`
(common causes: heap larger than available RAM, `vm.max_map_count` not applied).

---

## Step 18 — Initialise and unseal OpenBao (custodians present)

Have the 5 key custodians ready. Shares and the root token appear **on screen only**.

```bash
sudo deploy/steps/18-openbao-init.sh init      # prints 5 unseal keys + initial root token
sudo deploy/steps/18-openbao-init.sh unseal    # 3 custodians each paste their key
sudo deploy/steps/18b-openbao-configure.sh     # paste root token; creates KV, audit log, admin user; revokes root token
```

**Check**
```bash
sudo deploy/steps/18-openbao-init.sh status
```
`Initialized true`, `Sealed false`.

After every restart of `cs-openbao` (or VM2 reboot), OpenBao comes back **sealed** and three
custodians run `sudo deploy/steps/18-openbao-init.sh unseal`. Phase 1 services read their credentials
from files, so they keep working while OpenBao is sealed.

---

## Step 19 — NGINX and egress proxy

```bash
sudo deploy/steps/19-edge.sh
```

**Check** — from VM2 and then from your workstation:
```bash
curl -I https://cybersentinel.tsh.ae/healthz --resolve cybersentinel.tsh.ae:443:172.16.30.195
```
`HTTP/2 200`. In a browser on a user network, `https://cybersentinel.tsh.ae` shows the Cyber Sentinel
placeholder page with a valid padlock. (Needs the DNS record `cybersentinel.tsh.ae → 172.16.30.195`.)

---

## Step 20 — Ollama (no models yet)

```bash
sudo deploy/steps/20-ollama.sh
```

Installs the pinned Ollama release as a native service bound to `172.31.40.1:11434`, CPU-pinned,
memory-capped and blocked from the internet by systemd. Models are added later through the approved
model lifecycle, never with an ad-hoc `ollama pull` on this host.

**Check**
```bash
systemctl status ollama --no-pager | head -5
ss -ltn | grep 11434
curl -s http://172.31.40.1:11434/api/version
```
Listening only on `172.31.40.1:11434`; the version matches `CS_OLLAMA_VERSION`.

---

## Step 21 — Monitoring and alerting

```bash
sudo deploy/steps/21-monitoring.sh
```

**Check**
1. Open `https://cybersentinel.tsh.ae/grafana/` from an admin network. User `csadmin`, password:
   `sudo cat /opt/cybersentinel/secrets/grafana_admin`. Change it at first login.
2. Test an alert email (skip until alert email is set; see "Alert email later"):
   ```bash
   docker stop cs-valkey; sleep 240; docker start cs-valkey
   ```
   Within about 4 minutes the alert mailbox receives "Container cs-valkey is not healthy", then a
   resolved message.

---

## Step 22 — Backups

```bash
sudo deploy/steps/22-backups.sh
```

Nightly at 02:30: pgBackRest full backup, then a restic snapshot of backups, configuration, secrets,
PKI, certificates and OpenBao data to `/data/backup/restic`, and to `CS_RESTIC_REPOSITORY` when set.

**Check**
```bash
systemctl list-timers cs-backup.timer
sudo RESTIC_PASSWORD_FILE=/opt/cybersentinel/secrets/restic restic -r /data/backup/restic snapshots
```

Keep a copy of `/opt/cybersentinel/secrets/restic` **off the server** (password manager): without it
the backups cannot be decrypted.

---

## Step 23 — Restore test

```bash
sudo deploy/steps/23-restore-test.sh
```

**Check:** prints `PostgreSQL restore verified` and appends a line to
`/var/lib/cybersentinel/restore-tests.log`. Repeat monthly.

---

## Step 24 — External watchdog (on a host other than VM2)

On any Linux host that can reach `https://cybersentinel.tsh.ae` and your mail relay:

```bash
sudo install -m 0755 cs-watchdog.sh /usr/local/sbin/cs-watchdog      # copy from deploy/watchdog/
sudo tee /etc/cs-watchdog.env >/dev/null <<'EOF'
URL=https://cybersentinel.tsh.ae
SMTP_URL=smtp://YOUR-MAIL-RELAY:25
MAIL_FROM=cs-watchdog@tsh.ae
MAIL_TO=YOUR-ALERT-MAILBOX
THRESHOLD=10
EOF
sudo tee /etc/systemd/system/cs-watchdog.service >/dev/null <<'EOF'
[Unit]
Description=Cyber Sentinel external watchdog
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cs-watchdog
EOF
sudo tee /etc/systemd/system/cs-watchdog.timer >/dev/null <<'EOF'
[Unit]
Description=Cyber Sentinel external watchdog every minute
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now cs-watchdog.timer
```

**Check:** on VM2 run `docker stop cs-nginx`, wait 11 minutes, confirm the "[DOWN]" email, then
`docker start cs-nginx` and confirm "[RECOVERED]".

---

## Step 25 — Pin image digests

```bash
cd /opt/cybersentinel/src
sudo tools/pin-digests.sh
git diff deploy/images.env
```

Send the diff back (or commit it) so the repository records the exact images running.

---

## Step 26 — Acceptance checks

```bash
sudo deploy/verify/phase1-checks.sh
```

**Check:** `Result: N passed, 0 failed`. Paste the full output into the thread; it is recorded in
`docs/status-register.md` and phase 1 is marked **tested**.

---

## Step 27 — Reboot test

```bash
reboot
# after it comes back:
sudo deploy/steps/18-openbao-init.sh unseal     # 3 custodians
sudo deploy/verify/phase1-checks.sh
```

**Check:** all containers return healthy on their own, and the acceptance checks pass again.

---

## Troubleshooting

| Symptom | Look at | Usual fix |
| --- | --- | --- |
| A container is unhealthy | `docker logs --tail 100 <name>` | Fix the config under `/opt/cybersentinel/config`, re-run the step |
| `permission denied` on `/data/...` | `ls -ln /data` | Re-run step 17 or 21; they set ownership from each image's user |
| Console times out from a workstation (works on VM2 itself) | `nft list table inet cs_guard`: the `80, 443` drop rule's counter rises | The PC is on another subnet. Add its network to `CS_USER_NETS` (and `CS_ADMIN_NETS` for Grafana), re-run steps 14, 16 and 19 |
| Certificate warning in browser | `openssl s_client -connect 172.16.30.195:443 -servername cybersentinel.tsh.ae -showcerts` | Append intermediate CA to the `.crt`, `docker restart cs-nginx` |
| No alert emails | `docker logs cs-alertmanager` | Check SMTP values in site.env, re-run steps 16 and 21 |
| Ollama will not start | `journalctl -u ollama -n 50` | Confirm `ip addr show cs-ai` has 172.31.40.1 (step 13) |
| Backup failed | `journalctl -u cs-backup -n 100` | Check disk space on `/data`, pgBackRest stanza (`docker exec -u postgres cs-postgres pgbackrest --stanza=cs check`) |

---

## Changing VM2's IP address after install

Only `CS_HOST_IP` in `/etc/cybersentinel/site.env` and the DNS record hold VM2's address. The firewall
(step 14) uses the interface name and networks, and the certificate uses the host name, so neither changes.

```bash
ip -br addr                                        # confirm the new address is on CS_LAN_IF
sudo sed -i 's/^CS_HOST_IP=.*/CS_HOST_IP=172.16.30.195/' /etc/cybersentinel/site.env
cd /opt/cybersentinel/src && sudo git pull
sudo deploy/steps/12-preflight.sh                  # fails if CS_LAN_IF does not carry CS_HOST_IP
sudo deploy/steps/16-render-config.sh
sudo deploy/steps/19-edge.sh                       # re-binds NGINX 80/443 to the new address
sudo deploy/verify/phase1-checks.sh
```

Also update: the DNS A record, the external watchdog host's firewall if it filters by destination, and
any allowlists on Wazuh (172.16.30.170) and Clear NDR (172.16.30.169) that name the old address
(see below).

## Forgotten OpenBao administrator password

The root token was revoked in step 18b, so a forgotten administrator password is reset with a one-time root
token that 3 of the 5 unseal key custodians authorise. OpenBao must be unsealed.

```bash
sudo deploy/steps/18c-openbao-reset-admin.sh
```

1. Enter the account name (Enter for `tshadmin`) and the new password twice (hidden, 16+ characters).
2. Each of 3 custodians types their unseal key share (hidden).
3. Expected: `[ok] password set for OpenBao administrator tshadmin` and `[ok] one-time root token revoked`.

The one-time token is protected by a one-time password that stays in the script's memory, is used for this one
change and is revoked straight away. The OpenBao audit log records the generation and the change. Store the new
password in the password manager.

## Wazuh and Clear NDR allowlists

Phase 1 only probes Wazuh from VM2 (ports 55000 and 9200, warnings only). Before phase 3 integration,
allow **172.16.30.195** (and remove 172.16.30.190 if it was added) on:

| System | Port | Purpose |
| --- | --- | --- |
| Wazuh 172.16.30.170 | 55000/tcp | Wazuh manager API |
| Wazuh 172.16.30.170 | 9200/tcp | Wazuh indexer (alerts read) |
| Clear NDR 172.16.30.169 | per NDR API/export config | NDR alerts and flows |

On Wazuh with UFW, for example:

```bash
sudo ufw allow from 172.16.30.195 to any port 55000 proto tcp comment 'Cyber Sentinel VM2'
sudo ufw allow from 172.16.30.195 to any port 9200 proto tcp comment 'Cyber Sentinel VM2'
sudo ufw status numbered        # delete any 172.16.30.190 rule: sudo ufw delete <n>
```

Check from VM2: `sudo deploy/steps/12-preflight.sh` shows `[ok] Wazuh 172.16.30.170:55000 reachable`
and `:9200 reachable`.

## Alert email later

When the mail relay and mailbox are known:

```bash
sed -i 's/^CS_SMTP_HOST=.*/CS_SMTP_HOST=mail.example.ae/; s/^CS_ALERT_TO=.*/CS_ALERT_TO=soc@example.ae/' /etc/cybersentinel/site.env
# if the relay needs STARTTLS or another port: edit CS_SMTP_PORT / CS_SMTP_REQUIRE_TLS / CS_SMTP_FROM too
cd /opt/cybersentinel/src
deploy/steps/16-render-config.sh
deploy/steps/21-monitoring.sh
```
Then run the alert email test from step 21.
