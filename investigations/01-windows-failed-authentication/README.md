# Investigation 01 — Windows Failed Authentication Analysis

## Executive Summary

Investigated a Windows failed authentication alert detected by Wazuh SIEM.
Correlated Windows Security Event Logs with centralized SIEM alerts,
analyzed authentication failure codes and reconstructed an authentication
timeline using PowerShell.

The investigation identified a single failed interactive authentication
attempt followed by successful cached authentication and workstation
unlock events within seven seconds.

The available evidence suggested likely benign activity, with no
indicators of brute-force activity or confirmed account compromise
identified within the investigation scope.

## 1. Incident Overview

| Field | Details |
|---|---|
| Case ID | SOC-001 |
| Investigation Date | December 30, 2026 |
| Event Date | December 27, 2026 |
| Category | Authentication Failure |
| Severity | Low |
| Operating System | Windows 11 Pro |
| SIEM | Wazuh |
| Windows Event ID | 4625 |
| Wazuh Rule ID | 60122 |
| Wazuh Rule Level | 5 |
| EventRecordID | 22246 |
| Source IP | 127.0.0.1 |
| Logon Type | 2 — Interactive |
| Classification | Likely Benign True Positive |
| Status | Investigation Completed |

## 2. Investigation Objectives

- Identify and investigate failed Windows authentication attempts.
- Determine the authentication method and failure reason.
- Correlate endpoint security logs with Wazuh SIEM alerts.
- Identify subsequent successful authentication activity.
- Assess potential unauthorized access and account compromise.
- Document findings and recommend appropriate response actions.

## 3. Tools and Technologies

| Tool | Purpose |
|---|---|
| Wazuh SIEM | Centralized monitoring and alert investigation |
| Windows Event Viewer | Endpoint security log analysis |
| PowerShell | Event extraction, filtering and correlation |
| VMware Fusion | Virtualized security lab environment |
| Windows 11 Pro | Monitored endpoint |
| Ubuntu Linux | Wazuh server |

## 4. Investigation Methodology

### 4.1 Initial Alert Identification

Filtered Windows Security Event Logs for Event ID 4625 to identify
failed authentication attempts.

One failed authentication event was identified at 07:55:13 AM
on December 27, 2026.

![Windows Failed Logon](screenshots/01-windows-failed-logon.png)

### 4.2 SIEM Alert Investigation

Investigated the corresponding authentication failure through the
Wazuh Threat Hunting interface.

#### Wazuh DQL Query

```text
agent.id:"002" AND data.win.system.eventID:"4625"
```

#### Findings

- Wazuh Rule ID 60122 was triggered.
- The alert was assigned severity level 5.
- The rule description indicated an unknown username or incorrect password.
- One matching failed authentication alert was identified.

![Wazuh Failed Logon Alert](screenshots/02-wazuh-failed-logon-alert.png)

### 4.3 Windows Authentication Failure Analysis

Examined the original Windows Security Event to determine the
underlying authentication failure reason.

| Field | Value |
|---|---|
| SubjectUserName | SOWRAV$ |
| TargetUserName | Unavailable |
| Status | 0xC000006D |
| SubStatus | 0xC0000380 |
| FailureReason | %%2304 |

The general status code indicated a logon failure.

The more specific substatus code, 0xC0000380, corresponds to
STATUS_SMARTCARD_WRONG_PIN, indicating an incorrect PIN condition.

The exact credential provider could not be confirmed from the
available evidence.

![Windows Authentication Details](screenshots/03-windows-authentication-details.png)

### 4.4 Source and Authentication Context Analysis

Examined additional event fields through Wazuh Document Details.

| Field | Value |
|---|---|
| Agent IP | 192.168.159.138 |
| Source IP | 127.0.0.1 |
| Logon Type | 2 |
| Logon Process | User32 |
| Authentication Package | Negotiate |
| Process Name | C:\Windows\System32\svchost.exe |

The loopback source address and interactive logon type supported
a local authentication attempt.

No external source IP was identified in the investigated event.

![Wazuh Event Details](screenshots/04-wazuh-event-details.png)

### 4.5 PowerShell Log Extraction

Used PowerShell to retrieve successful and failed authentication
events within a defined investigation window.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
    StartTime = [datetime]'2026-12-27T07:50:00'
    EndTime = [datetime]'2026-12-27T08:05:00'
} | Sort-Object TimeCreated |
Select-Object TimeCreated, Id, RecordId
```

The initial investigation identified multiple successful logon
events requiring further filtering by authentication type.

Filtering specifically for Logon Type 2 revealed the original
failed authentication event without a subsequent successful
Type 2 logon during the selected window.

![PowerShell Authentication Correlation](screenshots/05-powershell-authentication-correlation.png)

### 4.6 Authentication Timeline Reconstruction

Expanded the investigation to include additional authentication types.

| Logon Type | Description |
|---|---|
| 2 | Interactive |
| 7 | Workstation Unlock |
| 10 | Remote Interactive |
| 11 | Cached Interactive |
| 13 | Cached Unlock |

#### PowerShell Investigation Script

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
    StartTime = [datetime]'2026-12-27T07:55:00'
    EndTime = [datetime]'2026-12-27T08:05:00'
} | ForEach-Object {

    $e = $_
    $d = @{}

    ([xml]$e.ToXml()).Event.EventData.Data |
    ForEach-Object {
        $d[$_.Name] = $_.InnerText
    }

    if ($d.LogonType -in '2','7','10','11','13') {
        [PSCustomObject]@{
            Time      = $e.TimeCreated
            EventID   = $e.Id
            User      = $d.TargetUserName
            LogonType = $d.LogonType
            RecordID  = $e.RecordId
        }
    }

} | Sort-Object Time | Format-Table -AutoSize
```

#### Reconstructed Timeline

| Time | Event ID | Logon Type | Record ID | Activity |
|---|---|---|---|---|
| 07:55:02 | 4624 | 11 | 22179 | Cached authentication |
| 07:55:02 | 4624 | 11 | 22180 | Cached authentication |
| 07:55:13 | 4625 | 2 | 22246 | Failed interactive authentication |
| 07:55:19 | 4624 | 11 | 22659 | Successful cached authentication |
| 07:55:19 | 4624 | 11 | 22660 | Successful cached authentication |
| 07:55:20 | 4624 | 7 | 22909 | Workstation unlock |
| 07:55:20 | 4624 | 7 | 22910 | Workstation unlock |

All timestamps reflect the Windows endpoint's displayed local time.

#### Key Findings

- One failed interactive authentication attempt was observed.
- Successful cached authentication events occurred six seconds later.
- Workstation unlock events occurred seven seconds later.
- No repeated authentication failure pattern was observed.

![Authentication Timeline](screenshots/06-authentication-timeline.png)

### 4.7 Windows and Wazuh Event Correlation

Used the Windows EventRecordID to locate the corresponding
security alert within Wazuh.

#### Wazuh DQL Query

```text
agent.id:"002" AND data.win.system.eventRecordID:"22246"
```

The query returned one matching authentication failure alert
associated with the monitored Windows endpoint.

| Correlation Field | Result |
|---|---|
| Windows EventRecordID | 22246 |
| Wazuh EventRecordID | 22246 |
| Agent ID | 002 |
| Windows Event ID | 4625 |
| Wazuh Rule ID | 60122 |
| Matching Alerts | 1 |
| Correlation Status | Verified |

![Wazuh EventRecordID Correlation](screenshots/07-wazuh-eventrecordid-correlation.png)

## 5. Threat Assessment

The following potential explanations were evaluated.

| Hypothesis | Assessment |
|---|---|
| Brute-force attack | Unlikely based on the single observed failure |
| Password spraying | No supporting multi-account pattern observed |
| Remote unauthorized access | No supporting evidence in the investigated event |
| Incorrect local PIN | Consistent with the authentication substatus |
| Legitimate workstation unlock | Consistent with subsequent authentication activity |

## 6. MITRE ATT&CK Considerations

The following techniques were considered during the investigation.

| Technique ID | Technique | Assessment |
|---|---|---|
| T1110 | Brute Force | Insufficient evidence |
| T1078 | Valid Accounts | No confirmed malicious account usage |

These techniques were evaluated as investigation hypotheses.
No adversary technique was confirmed.

## 7. Final Verdict

**Classification — Likely Benign True Positive**

The authentication failure was a genuine security event correctly
detected by Wazuh.

The isolated failure, loopback source address, incorrect PIN
substatus and subsequent successful authentication activity
supported a likely benign explanation.

No evidence of sustained authentication attacks or confirmed
account compromise was identified within the reviewed event window.

## 8. Investigation Limitations

- The failed authentication event did not contain a usable target username.
- The subsequent successful authentication events could not be
  conclusively attributed to the same account.
- A timestamp discrepancy existed between the Windows event and
  Wazuh alert.
- The investigation was limited to the available endpoint and SIEM logs.
- Independent user confirmation was unavailable.

## 9. Recommended Response

- Verify the authentication activity with the endpoint user.
- Continue monitoring for repeated authentication failures.
- Review any unexpected privileged or remote authentication events.
- Verify time synchronization between the endpoint and SIEM server.
- Escalate if additional suspicious activity is identified.

Immediate endpoint isolation was not recommended based on the
available evidence.

## 10. Lessons Learned

- SIEM alert descriptions should be validated against original logs.
- Windows authentication substatus codes provide additional
  investigation context.
- Filtering only one logon type can exclude relevant authentication events.
- EventRecordID supports correlation between endpoint logs and SIEM alerts.
- Successful authentication following a failure requires contextual analysis.
- Investigation findings should distinguish confirmed evidence from
  analytical assumptions.

## 11. Skills Demonstrated

- Security Operations Center (SOC) Alert Triage
- Windows Security Event Log Analysis
- Wazuh SIEM Investigation
- PowerShell Scripting and Log Extraction
- Authentication Failure Analysis
- Incident Timeline Reconstruction
- Security Event Correlation
- Threat Assessment
- MITRE ATT&CK Analysis
- Incident Documentation

## 12. References

- [Microsoft — Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft — Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft — NTSTATUS Values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [Microsoft — Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [MITRE ATT&CK — Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK — Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- [Wazuh Documentation](https://documentation.wazuh.com/)

---

This investigation was conducted in a personal virtualized
cybersecurity home lab. Private IP addresses are retained for
technical context. Selected account information has been redacted
from supporting screenshots.
