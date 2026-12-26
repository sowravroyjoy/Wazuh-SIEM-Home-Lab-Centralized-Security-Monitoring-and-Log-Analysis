# Implementation Screenshots

## 1. Wazuh Dashboard

Centralized security monitoring dashboard displaying
active agents and security alert severity distribution.

![Wazuh Dashboard](01-wazuh-dashboard.png)

## 2. Connected Endpoints

Successfully enrolled and verified two active endpoint
agents across Kali Linux and Windows 11.

![Connected Agents](02-connected-agents.png)

## 3. Kali Linux Endpoint

Linux endpoint monitoring, system inventory and
security event statistics.

![Kali Linux Agent](03-kali-agent.png)

## 4. Windows 11 Endpoint

Windows endpoint monitoring, system inventory and
security event statistics.

![Windows Agent](04-windows-agent.png)

## 5. VirusTotal Configuration

Configured VirusTotal integration with Wazuh File
Integrity Monitoring (FIM) for hash reputation checks.

![VirusTotal Configuration](05-virustotal-config.png)

## 6. VirusTotal Integration Event

Verified a VirusTotal integration event associated
with a monitored Windows Registry change. The queried
hash returned no matching database record.

![VirusTotal Event](06-virustotal-event.png)

## 7. AbuseIPDB Configuration

Configured a custom AbuseIPDB integration associated
with Wazuh rules 100002 and 100003 for IP reputation
enrichment.

End-to-end enrichment validation is pending.

![AbuseIPDB Configuration](07-abuseipdb-config.png)

## 8. Custom SSH Detection Rules

Validated custom Wazuh detection rules using simulated
SSH authentication logs, generating 10 matching
alerts across successful and failed authentication
scenarios.

![SSH Detection](08-ssh-detection.png)
