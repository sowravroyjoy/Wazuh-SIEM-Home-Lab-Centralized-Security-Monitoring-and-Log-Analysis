# Wazuh SIEM Home Lab — Centralized Security Monitoring and Log Analysis

## Project Overview

This project demonstrates the deployment of a centralized Security Information and Event Management (SIEM) environment using Wazuh.

I built a virtualized home lab using VMware Fusion on a MacBook Pro to develop practical skills in endpoint monitoring, security event analysis, threat intelligence integration, and incident investigation.

The environment consists of an Ubuntu-based Wazuh server and two monitored endpoints running Kali Linux and Windows 11.

## Project Objectives

- Deploy and configure a centralized SIEM solution.
- Monitor Windows and Linux endpoints.
- Integrate external threat intelligence platforms.
- Develop practical security monitoring and investigation skills.
- Build a foundation for future SOC investigation projects.

## Technologies Used

| Technology | Purpose |
|---|---|
| VMware Fusion | Virtualization |
| Ubuntu Linux | Wazuh server |
| Kali Linux | Monitored Linux endpoint |
| Windows 11 | Monitored Windows endpoint |
| Wazuh | SIEM and endpoint security monitoring |
| AbuseIPDB | IP reputation analysis |
| VirusTotal | File reputation and threat intelligence |
| PowerShell | Windows agent deployment and troubleshooting |

## Lab Architecture

```mermaid
flowchart TD
    subgraph LAB["MacBook Pro — VMware Fusion"]
        K["Kali Linux<br/>Wazuh Agent"]
        W["Windows 11<br/>Wazuh Agent"]
        S["Ubuntu Server<br/>Wazuh SIEM"]

        K -->|Security Events| S
        W -->|Security Events| S
    end

    S <-->|IP Reputation| A["AbuseIPDB"]
    S <-->|Threat Intelligence| V["VirusTotal"]
```

## Implementation

### Phase 1 — Virtual Environment Setup

- Installed VMware Fusion on macOS.
- Created three virtual machines.
- Established a virtual network for communication between the server and monitored endpoints.

### Phase 2 — Wazuh Server Deployment

- Installed Wazuh on Ubuntu Linux.
- Accessed the Wazuh dashboard.
- Established a centralized security monitoring environment.

### Phase 3 — Kali Linux Agent Deployment

- Installed the Wazuh agent on Kali Linux.
- Configured the agent to communicate with the Wazuh manager.
- Verified agent connectivity through the Wazuh dashboard.

### Phase 4 — Windows 11 Agent Deployment

- Downloaded the Wazuh Windows agent installer.
- Verified the installer's digital signature using PowerShell.
- Installed Wazuh agent version 4.14.12.
- Configured the Wazuh manager IP address.
- Verified successful agent connectivity through the dashboard.

### Phase 5 — Threat Intelligence Integration

Integrated two external threat intelligence platforms with Wazuh to support security investigations.

#### AbuseIPDB

- Integrated AbuseIPDB for IP reputation analysis.
- Intended to enrich security events with IP abuse confidence scores and reported malicious activity.
- Supports investigation of potentially suspicious network activity.

#### VirusTotal

- Integrated VirusTotal with Wazuh.
- Intended to support file reputation analysis and malware detection.
- Supports investigation of suspicious file activity using threat intelligence.

## Implementation Status

| Component | Status |
|---|---|
| Wazuh Server | Operational |
| Kali Linux Agent | Active |
| Windows 11 Agent | Active |
| AbuseIPDB | Configured |
| VirusTotal | Integrated and Verified |
| Security Event Collection | Verified |
| Custom SSH Detection Rules | Verified |
| VirusTotal Event Validation | Completed |
| AbuseIPDB Enrichment Validation | Pending |

## Implementation Evidence

The following screenshots demonstrate the Wazuh SIEM
deployment, endpoint connectivity, security monitoring,
VirusTotal integration, AbuseIPDB configuration and
custom SSH detection rules.

[View Implementation Screenshots](screenshots/README.md)

## Security Investigations

The following case studies demonstrate hands-on security alert triage,
endpoint investigation, SIEM event correlation and incident reporting.

| Case ID | Investigation | Tools | Status |
|---|---|---|---|
| SOC-001 | [Windows Failed Authentication Analysis](investigations/01-windows-failed-authentication/README.md) | Wazuh, PowerShell, Event Viewer | Completed |

## Security and Privacy Notice

This project was conducted in a personal virtualized home lab.

Private IP addresses are intentionally displayed to demonstrate
network architecture, endpoint communication and security event
correlation.

All authentication simulations and security monitoring activities
were performed in a controlled environment.

## Troubleshooting

### Windows Agent Installation — Error 1619

During the Windows agent deployment, Windows Installer returned error code 1619 and failed to complete the installation.

#### Investigation

- Verified the installer file existed using PowerShell.
- Checked the downloaded file size.
- Verified the digital signature of the installer.
- Confirmed that the Wazuh service had not been installed.

#### Resolution

Launched the MSI installer directly from its download directory using the local filename and supplied the Wazuh manager address.

The installation completed successfully, and the endpoint subsequently appeared as Active in the Wazuh dashboard.

## Skills Demonstrated

- SIEM deployment and configuration
- Windows and Linux endpoint management
- Endpoint agent deployment
- Threat intelligence integration
- PowerShell troubleshooting
- Virtualization and networking
- Technical documentation

## Future Investigation Projects

- [ ] Windows authentication failure investigation
- [ ] Suspicious PowerShell activity investigation
- [ ] Unauthorized user account creation detection
- [ ] Privilege escalation investigation
- [ ] Suspicious network traffic analysis
- [ ] AbuseIPDB IP reputation investigation
- [ ] VirusTotal file reputation investigation
- [ ] MITRE ATT&CK technique mapping
- [ ] Incident investigation and reporting

## Security and Privacy

API keys, credentials, authentication keys and sensitive network information are excluded from this repository.

All security monitoring activities are conducted within a personal home lab environment for educational purposes.

## Author

**Sowrav Roy Joy**

- Master's in Computer Engineering
- CompTIA Security+
- Aspiring SOC Analyst
