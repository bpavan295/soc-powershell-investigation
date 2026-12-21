
# SOC Investigation - Encoded PowerShell Execution

## About This Project

I completed this project to practice investigating suspicious endpoint activity using Windows Sysmon logs.

For this investigation, I used a publicly available simulated dataset from Splunk Attack Data. My goal was to identify an encoded PowerShell execution, decode the command, investigate related events, and determine what the available evidence could tell me about the activity.

I treated this as a SOC investigation by reviewing the logs, identifying the suspicious process, correlating related events, and documenting my findings.

The original events were collected by Splunk Attack Data. I performed the analysis independently using the supplied dataset.

## Tools and Technologies

- Windows Sysmon
- Python
- XML event analysis
- PowerShell command analysis
- MITRE ATT&CK
- SHA-256 hashing
- Splunk Attack Data (simulated dataset)

## Dataset Information

**Source:** [Splunk Attack Data - Encoded PowerShell](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1059.001/encoded_powershell)

The dataset contains 1,185 Sysmon events from a simulated Windows environment.

| Dataset Detail | Value |
|---|---|
| Total events | 1,185 |
| First event (UTC) | 2021-01-19 13:20:18 |
| Last event (UTC) | 2021-01-19 13:28:22 |
| Investigated host | win-dc-397.attackrange.local |
| Investigation case ID | SOC-003 |

I did not generate the original Sysmon telemetry. I used it to practice the investigation process.

## Investigation Objectives

I wanted to answer the following questions:

1. What PowerShell command was executed?
2. What did the encoded argument contain?
3. Which process launched PowerShell?
4. What other events were associated with the execution?
5. Was there evidence of network communication or persistence?
6. Did the available evidence support a malicious or benign conclusion?

## 1. Initial Log Review

I started by reviewing the available Sysmon events and counting each event type.

### Sysmon Event Distribution

| Event ID | Description | Count |
|---|---|---|
| 1 | Process Creation | 64 |
| 10 | Process Access | 1,015 |
| 11 | File Creation | 3 |
| 13 | Registry Value Set | 51 |
| 22 | DNS Query | 52 |
| **Total** | | **1,185** |

This gave me an overview of the available telemetry before I focused on the PowerShell execution.

![Sysmon Event Distribution](screenshots/P3-E01-Sysmon-Event-Distribution.png)

## 2. Identifying the Suspicious PowerShell Process

During the investigation, I identified a Sysmon Event ID 1 showing an encoded PowerShell execution.

### Process Details

| Field | Value |
|---|---|
| Event ID | 1 - Process Creation |
| Event Record ID | 33445 |
| Timestamp (UTC) | 2021-01-19 13:27:04.921 |
| Host | win-dc-397.attackrange.local |
| User | ATTACKRANGE\Administrator |
| Process | powershell.exe |
| Process ID | 5948 |
| Parent Process | cmd.exe |
| Parent PID | 4936 |
| Integrity Level | High |

The PowerShell command included:

```text
-Exec bypass -enc
```

These arguments stood out because they can be used to bypass PowerShell execution policy and execute an encoded command.

The command was also running with elevated privileges on a simulated domain controller, which made it worth investigating further.

However, I did not assume that the execution was malicious based only on these arguments.

![Encoded PowerShell Execution](screenshots/P3-E02-Encoded-PowerShell-Execution.png)

## 3. Decoding the PowerShell Command

I extracted the Base64-encoded argument from the process creation event.

PowerShell's encoded command parameter commonly uses UTF-16LE text, so I used Python to decode the argument.

The decoded command was:

```powershell
Write-Host "Hello World"
```

The command simply prints a message to the console.

This was an important finding because the original command-line arguments looked suspicious, but the decoded content did not contain an obvious malicious payload.

I recorded the decoded result and continued reviewing the surrounding activity instead of immediately treating the event as a confirmed attack.

![PowerShell Payload Decoding](screenshots/P3-E03-PowerShell-Payload-Decoding.png)

## 4. Process Correlation

Next, I used the PowerShell ProcessGuid to identify related Sysmon events.

**ProcessGuid:**

```text
{E983936C-DE28-6006-9809-00000000A301}
```

I identified 10 correlated events.

| Event ID | Description | Count |
|---|---|---|
| 1 | Process Creation | 1 |
| 10 | Process Access | 8 |
| 11 | File Creation | 1 |
| **Total** | | **10** |

The process access events involved:

- cmd.exe
- csrss.exe
- conhost.exe
- svchost.exe
- lsass.exe

These events showed other processes accessing the PowerShell process.

Although `lsass.exe` appeared in the correlated events, I did not interpret this as credential dumping. The recorded access direction was from LSASS to PowerShell, not PowerShell to LSASS.

The correlation helped me understand what was happening around the process without assuming that every related event was malicious.

![Process Correlation](screenshots/P3-E04-Process-Correlation.png)

## 5. File Creation and DNS Investigation

### File Creation

I found one Sysmon Event ID 11 associated with the PowerShell process.

The created file was:

```text
C:\Users\Administrator\AppData\Local\Temp\__PSScriptPolicyTest_1py4clft.gbo.ps1
```

The filename is consistent with a temporary PowerShell execution-policy test file.

I did not identify evidence that this file contained a malicious payload.

### DNS Activity

The dataset contained 52 Sysmon Event ID 22 DNS Query events.

I checked for DNS activity associated with the investigated PowerShell ProcessGuid, but I did not find a matching DNS event.

This does not prove that the process made no network connections.

The dataset did not contain Sysmon Event ID 3 (Network Connection), so I could not fully verify network behavior from the available telemetry.

### Registry Activity

The dataset also contained 51 Sysmon Event ID 13 Registry Value Set events.

I reviewed the available registry telemetry and did not identify registry persistence activity linked to the investigated PowerShell process.

These findings are limited to the supplied dataset.

![File Creation and DNS Correlation](screenshots/P3-E05-File-Creation-DNS-Correlation.png)

## 6. Investigation Timeline

I created a timeline using the correlated Sysmon events to understand the sequence of activity.

| Time (UTC) | Event ID | Activity |
|---|---|---|
| 13:27:04.923423 | 1 | PowerShell process created |
| 13:27:04.923651 | 10 | cmd.exe accessed PowerShell |
| 13:27:04.923800 | 10 | csrss.exe accessed PowerShell |
| 13:27:04.924905 | 10 | conhost.exe accessed PowerShell |
| 13:27:04.953760 | 10 | svchost.exe accessed PowerShell |
| 13:27:04.966459 | 11 | PowerShell temporary file created |
| 13:27:05.004903 | 10 | lsass.exe accessed PowerShell |
| 13:27:05.004972 | 10 | lsass.exe accessed PowerShell |
| 13:27:05.044049 | 10 | svchost.exe accessed PowerShell |
| 13:27:05.044207 | 10 | svchost.exe accessed PowerShell |

The correlated events occurred within approximately 121 milliseconds.

The timeline showed the PowerShell process creation, surrounding process access events, and the temporary file creation.

![Investigation Timeline](screenshots/P3-E06-Investigation-Timeline.png)

The complete timeline is available here:

[View Investigation Timeline (CSV)](findings/SOC-003-timeline.csv)

## 7. MITRE ATT&CK Mapping

The observed activity maps to:

| Field | Value |
|---|---|
| Technique ID | T1059.001 |
| Technique | PowerShell |
| Tactic | Execution |

The use of PowerShell with an encoded command is consistent with this technique.

However, identifying a technique does not automatically establish that the execution was malicious or that a compromise occurred.

## 8. Investigation Findings

My investigation identified the following:

- An encoded PowerShell command executed under an administrator account.
- The command used `-Exec bypass` and `-enc`.
- The decoded payload was `Write-Host "Hello World"`.
- The parent process was `cmd.exe`.
- I correlated 10 Sysmon events using the PowerShell ProcessGuid.
- A temporary PowerShell execution-policy test file was created.
- I did not identify a DNS query linked to the investigated ProcessGuid.
- I did not identify related registry persistence activity.
- The available telemetry did not establish a malicious payload or confirmed compromise.

## 9. Final Assessment

**Disposition: Suspicious technique observed; no confirmed malicious payload in available telemetry; pending contextual validation.**

The PowerShell execution was suspicious because of its encoded command, execution-policy bypass argument, elevated privileges, and execution on a simulated domain controller.

However, decoding the command revealed only:

```powershell
Write-Host "Hello World"
```

Based on the available events, the activity appeared consistent with benign or simulated testing.

I would not automatically close the alert as benign in a real SOC without confirming the context.

Before closing the investigation, I would want to verify:

- Whether the execution was part of authorized testing or administration.
- Whether the host owner recognized the activity.
- Whether other suspicious commands were executed around the same time.
- Whether additional endpoint or network telemetry showed malicious behavior.

If the execution was unauthorized, involved additional suspicious activity, or could not be explained through approved testing, I would escalate it for further investigation.

## 10. Investigation Limitations

This investigation had several limitations:

- I used third-party simulated telemetry rather than logs generated in my own lab.
- The dataset did not contain Sysmon Event ID 3 network connection events.
- No matching DNS event does not prove that no network communication occurred.
- My correlation focused on the investigated PowerShell ProcessGuid.
- Additional parent-process ancestry and broader process activity review could provide more context.
- I did not have a full host forensic image or complete network telemetry.
- I could not independently verify whether the activity was authorized.

I documented these limitations because they affect how confidently I can classify the event.

## 11. Project Evidence and Findings

I saved the investigation screenshots and supporting files so the analysis can be reviewed.

### Screenshots

| Evidence | Description |
|---|---|
| [P3-E01](screenshots/P3-E01-Sysmon-Event-Distribution.png) | Sysmon event distribution |
| [P3-E02](screenshots/P3-E02-Encoded-PowerShell-Execution.png) | Encoded PowerShell process creation |
| [P3-E03](screenshots/P3-E03-PowerShell-Payload-Decoding.png) | Base64 payload decoding |
| [P3-E04](screenshots/P3-E04-Process-Correlation.png) | ProcessGuid event correlation |
| [P3-E05](screenshots/P3-E05-File-Creation-DNS-Correlation.png) | File creation and DNS review |
| [P3-E06](screenshots/P3-E06-Investigation-Timeline.png) | Investigation timeline |

### Investigation Files

- [Investigation Findings - JSON](findings/SOC-003-investigation.json)
- [Investigation Timeline - CSV](findings/SOC-003-timeline.csv)
- [Evidence Integrity Hashes - SHA-256](findings/SOC-003-hashes.sha256)

The SHA-256 file contains hashes for the original Sysmon log and my investigation JSON.

I verified both hashes locally before uploading the findings. I retained the original Sysmon log locally rather than redistributing the third-party dataset.

### Original Data Source

[Splunk Attack Data - Encoded PowerShell Dataset](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1059.001/encoded_powershell)

## 12. What I Learned

This project helped me improve my understanding of:

- Investigating suspicious Windows process creation.
- Reading Sysmon XML events.
- Decoding Base64-encoded PowerShell commands.
- Correlating events using ProcessGuid.
- Understanding the direction of process access activity.
- Reviewing file creation, DNS, and registry telemetry.
- Creating a chronological investigation timeline.
- Mapping observed behavior to MITRE ATT&CK.
- Distinguishing suspicious behavior from confirmed malicious activity.
- Writing an evidence-based SOC investigation report.

The biggest lesson I learned was that suspicious execution methods do not always mean the underlying command is malicious.

Decoding the command and reviewing the surrounding telemetry helped me make a more informed assessment.

## 13. Future Improvements

I plan to expand this investigation by:

- Reviewing the parent-process ancestry above `cmd.exe`.
- Searching the remaining process creation events for additional encoded commands.
- Performing a broader time-window DNS analysis.
- Writing a Sigma detection rule for encoded PowerShell.
- Translating the detection logic into Microsoft Sentinel KQL.
- Adding more investigation context and escalation criteria.

## Skills Practiced

**Security Operations:** Alert Triage, Endpoint Investigation, Event Correlation, Incident Analysis, Security Reporting

**Technical Skills:** Windows Sysmon, PowerShell, Python, XML Logs, Base64 Decoding, SHA-256, Timeline Analysis

**Frameworks:** MITRE ATT&CK T1059.001
