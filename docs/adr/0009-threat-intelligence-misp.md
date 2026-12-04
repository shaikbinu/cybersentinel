# ADR 0009: Threat intelligence and MISP (module 4)

Status: accepted, 4 Dec 2026 (SB approved the feeds and MISP on VM2)

## Decision

- **Indicator feeds** (cs-intel worker, hourly, through Squid): abuse.ch Feodo Tracker (botnet C2 IPs, critical)
  and Spamhaus DROP (hijacked or criminal networks, high). Hosts added to `deploy/config/squid/intel-feeds.txt`.
- **MISP** on VM2 from the official misp-docker images (core, web, modules) with its own MariaDB and Valkey on an
  internal network `cs_misp`. Only misp-core (172.31.20.40) may use Squid, and only for `www.circl.lu` (CIRCL
  OSINT feed, `deploy/config/squid/misp-feeds.txt`). The web interface is on port 8443 of the console address,
  from the user networks only (edge NGINX, nftables guard).
- The cs-intel worker pulls IDS-flagged MISP attributes (IP, domain, hostname, SHA-256, MD5; last 30 days) over
  the internal network with an API key generated at deploy time (`secrets/misp_api_key`).
- Indicators live in `intel.indicators`. Internal address ranges are never stored, whatever a feed says. An
  indicator not seen for 7 days is removed.
- Correlation rule **known_bad_ip**: an alert whose source address is on a list opens an incident (severity from
  the list: Feodo critical, others high). Domain and hash indicators can be looked up on the Threat Intelligence
  page; matching them against events needs event fields that arrive with later connectors.

## Why

SB wants confirmed-malicious activity surfaced. Known-bad lists turn otherwise ordinary alerts (for example a web
400 from a botnet C2 address) into actionable findings, without raising alert noise.
