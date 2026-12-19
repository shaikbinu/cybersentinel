# Switches (Huawei, HP) through Wazuh

The switches send syslog to the Wazuh server. The Cyber Sentinel rules on the Wazuh server pick out the events
(logins, failed logins, commands, configuration changes, ports up or down, spanning tree, loops, MAC flapping, port
security, ARP or DHCP attack protection, hardware, restarts). Cyber Sentinel copies those events through its existing
read-only Wazuh connection and shows them on the Switches page. Nothing is installed on a switch and nothing is ever
sent to one.

Order: 1. Wazuh server, 2. the firewall between the switches and the Wazuh server, 3. each switch.

## 1. On the Wazuh server

### 1.1 Install the rules

Copy `deploy/switches/wazuh/cybersentinel_switch_rules.xml` from the Cyber Sentinel server to the Wazuh server, then:

```
install -o wazuh -g wazuh -m 0660 cybersentinel_switch_rules.xml /var/ossec/etc/rules/cybersentinel_switch_rules.xml
```

Rule ids 119850 to 119899 are used. Check that no local rule already uses them:

```
grep -rn 'id="1198[5-9][0-9]"' /var/ossec/etc/rules/ | grep -v cybersentinel_switch_rules.xml
```

No output means they are free.

### 1.2 Accept syslog from the switches

In `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`, add one block per switch management network (or add the
network to the `<allowed-ips>` of an existing syslog block). Wazuh drops syslog from any address not listed.

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>SWITCH-MANAGEMENT-NETWORK/24</allowed-ips>
</remote>
```

If the Wazuh server runs a host firewall, allow UDP 514 from that network (ufw example):

```
ufw allow from SWITCH-MANAGEMENT-NETWORK/24 to any port 514 proto udp
```

### 1.3 Test, then restart

```
/var/ossec/bin/wazuh-logtest
```

Paste this line and press Enter:

```
Dec 19 2026 10:01:00+04:00 TEST-SW %%01SHELL/4/LOGINFAILED(s)[13]:Failed to login. (Ip=203.0.113.9, UserName=admin, Times=3, AccessType=STELNET)
```

Phase 3 must show rule id `119861`, level `5`, "Switch: login failed". Leave with Ctrl+C, then:

```
systemctl restart wazuh-manager && systemctl is-active wazuh-manager
```

Disk use on the Wazuh server: only lines that match an event rule are stored. Routine switch messages match only a
parent rule, which is never written to the alert index.

## 2. Firewall

If a firewall sits between the switch management network and the Wazuh server, allow UDP 514 from the switch
management addresses to the Wazuh server.

## 3. On each switch

Replace `WAZUH-IP` with the Wazuh server's address. Level "informational" is needed for logins and port events.

### Huawei (VRP)

```
system-view
info-center enable
info-center loghost WAZUH-IP facility local6
info-center source default channel loghost log level informational
quit
save
```

### HPE Comware (FlexNetwork 5130, 5510, 5940 and similar)

```
system-view
info-center enable
info-center loghost WAZUH-IP facility local6
info-center source default loghost level informational
quit
save
```

### HP / Aruba ProCurve (ArubaOS-Switch: 2530, 2930, 3810, 5400)

```
configure
logging WAZUH-IP
logging facility local6
logging severity info
write memory
```

### Aruba CX (AOS-CX: 6000, 6100, 6200, 6300, 8xxx)

```
configure terminal
logging WAZUH-IP udp 514 severity info
write memory
```

Add `vrf mgmt` to the logging line if the switch reaches the Wazuh server through its management port.

## 4. Check

1. On a switch, log out and log in again (or enter a wrong password once).
2. On the Wazuh server: `tail -n 5 /var/ossec/logs/alerts/alerts.log` shows a "Switch: ..." alert.
3. In Cyber Sentinel, the Switches page shows the switch within two minutes.

Nothing arriving: on the Wazuh server, `tcpdump -ni any udp port 514 -c 5` shows whether the lines reach it. If they
do and no alert appears, send one of the lines (with any password removed) so the rules can be matched to that
firmware's wording.

## Remove

Delete the rules file and the `<remote>` block on the Wazuh server and restart the manager; remove the log host on
each switch.
