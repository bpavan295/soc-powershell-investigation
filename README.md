
# SOC Investigation - Encoded PowerShell Execution

## About This Project

I worked on this project to practice investigating suspicious endpoint activity using Windows Sysmon logs.

Instead of setting up another lab, I used a publicly available simulated attack dataset from Splunk Attack Data. My goal was to investigate an encoded PowerShell execution, understand what the command was doing, and determine whether the available evidence showed malicious activity.

I approached this as a SOC investigation by reviewing the initial event, decoding the command, checking related process activity, and building a timeline of the events.

## Tools and Data Sources

- Windows Sysmon logs
- Python
- PowerShell command analysis
- XML event analysis
- MITRE ATT&CK
- Splunk Attack Data (public simulated dataset)

### Dataset Source

I used the following publicly available Sysmon dataset:

[Splunk Attack Data - Encoded PowerShell](https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1059.001/encoded_powershell)

The dataset contains 1,185 Sysmon events collected from a simulated Windows environment.

I used the dataset for investigation practice. I did not generate the original events myself.

## Investigation Objective

My objective was to answer a few questions:

- What PowerShell command was executed?
- What did the encoded argument contain?
- Which process launched PowerShell?
- What other events were related to the execution?
- Was there evidence of network activity or persistence?
- Did the available evidence support a malicious or benign conclusion?

## Initial Log Review

I started by reviewing the Sysmon XML events and identifying the event types available in the dataset.

### Event Distribution

| Sysmon Event ID | Event Type | Count |
|-----------------|------------|-------|
| 1 | Process Creation | 64 |
| 10 | Process Access | 1,015 |
| 11 | File Creation | 3 |
| 13 | Registry Value Set | 51 |
| 22 | DNS Query | 52 |
| **Total** | | **1,185** |

This helped me understand which types of telemetry were available before investigating the PowerShell activity.

## Suspicious PowerShell Execution

I identified a PowerShell process creation event with the following details:

| Field | Value |
|-------|-------|
| Sysmon Event ID | 1 |
| Event Record ID | 33445 |
| Timestamp (UTC) | 2021-01-19 13:27:04.921 |
| Host | win-dc-397.attackrange.local |
| User | ATTACKRANGE\Administrator |
| Process ID | 5948 |
| Parent Process | cmd.exe |
| Parent PID | 4936 |
| Integrity Level | High |

The PowerShell command line contained the arguments:

```text
-Exec bypass -enc
```

These arguments caught my attention because they can be used to bypass PowerShell execution policy and run Base64-encoded commands.

However, these arguments alone do not prove malicious activity.

## Decoding the PowerShell Command

PowerShell's `-EncodedCommand` argument commonly uses Base64-encoded UTF-16LE text.

I used Python to decode the encoded argument from the process creation event.

The decoded command was:

```powershell
Write-Host "Hello World"
```

The decoded command only prints a message.

Although the execution method was suspicious, the decoded content did not contain an obvious malicious payload.

This was an important part of the investigation because the command-line arguments initially looked more suspicious than the actual decoded command.

## Correlating Related Events

After identifying the PowerShell process, I used its ProcessGuid to search for related Sysmon events.

I found 10 correlated events:

| Event ID | Description | Count |
|----------|-------------|-------|
| 1 | PowerShell process creation | 1 |
| 10 | Other processes accessing PowerShell | 8 |
| 11 | File creation | 1 |
| **Total** | | **10** |

The ProcessAccess events included activity involving processes such as:

- cmd.exe
- csrss.exe
- conhost.exe
- svchost.exe
- lsass.exe

These events showed other processes accessing the PowerShell process.

I did not interpret them as evidence that PowerShell was accessing LSASS or performing credential dumping.

## File Creation Activity

I also found a Sysmon Event ID 11 associated with the PowerShell process.

The file path was:

```text
C:\Users\Administrator\AppData\Local\Temp\__PSScriptPolicyTest_1py4clft.gbo.ps1
```

This filename is consistent with a temporary file PowerShell creates while checking script execution policy.

I did not find evidence that this file was a malicious payload.

## DNS and Registry Review

I checked the available DNS and registry events for additional suspicious activity.

### DNS

The dataset contained 52 Sysmon DNS Query events.

I did not find a DNS event associated with the investigated PowerShell ProcessGuid.

This does not prove that the process had no network activity. The available dataset did not include Sysmon Event ID 3 (Network Connection), which limited network visibility.

### Registry

The dataset contained 51 Registry Value Set events.

I reviewed the available registry telemetry and did not identify persistence activity linked to the investigated PowerShell process.

This finding is limited to the events available in the dataset.

## Investigation Timeline

I organized the related events into a timeline to understand the sequence of activity.

The correlated PowerShell events occurred within approximately 121 milliseconds.

The timeline included:

1. PowerShell process creation.
2. Process access activity involving the PowerShell process.
3. Temporary PowerShell execution-policy test file creation.

I used the event timestamps and ProcessGuid to connect the related records.

## MITRE ATT&CK Mapping

The observed behavior is consistent with:

- Technique: T1059.001
- Name: PowerShell
- Tactic: Execution

The encoded PowerShell command demonstrated the technique, but the available evidence did not establish that a successful compromise occurred.

## Investigation Assessment

The encoded PowerShell execution was a valid detection opportunity because the process used `-enc` and `-Exec bypass`.

However, the decoded command was:

```powershell
Write-Host "Hello World"
```

I did not identify a malicious payload, confirmed persistence, or confirmed network communication associated with this execution in the available telemetry.

My assessment was that the activity was likely benign or simulated, but it would require additional context before closing it as benign in a real SOC.

For example, I would want to confirm whether the activity was part of authorized testing, administration, or a known change.

Without that confirmation, I would keep the event under investigation or escalate it according to the organization's procedures.

## Limitations

- The dataset was publicly available simulated attack data, not logs from my own endpoint.
- The dataset did not contain Sysmon Event ID 3, limiting network connection visibility.
- The absence of a DNS event does not prove that no network activity occurred.
- The investigation focused on the identified PowerShell process and related ProcessGuid events.
- Additional parent-process and surrounding activity analysis would strengthen the assessment.
- The available evidence did not establish malicious intent or confirmed compromise.

## What I Learned

This project helped me practice:

- Reading and interpreting Sysmon events.
- Investigating suspicious process creation.
- Decoding Base64-encoded PowerShell commands.
- Correlating events using ProcessGuid.
- Reviewing process access, file creation, DNS, and registry activity.
- Building an investigation timeline.
- Separating suspicious techniques from confirmed malicious behavior.
- Documenting findings and investigation limitations.

The biggest lesson for me was that a suspicious command line does not always mean the underlying activity is malicious. The surrounding evidence and context matter before reaching a conclusion.

## Future Improvements

I plan to expand the investigation by:

- Reviewing parent-process ancestry above cmd.exe.
- Checking other process creation events for related activity.
- Performing a time-window DNS investigation.
- Writing a Sigma detection rule for encoded PowerShell.
- Converting the detection into KQL for Microsoft Sentinel.

## Project Evidence

I will add the investigation screenshots, event timeline, and findings files to this repository.

The original dataset is available through the Splunk Attack Data link above.

## Skills Practiced

Sysmon, Windows Event Logs, PowerShell Analysis, Python, XML Log Analysis, Event Correlation, Alert Triage, Incident Investigation, MITRE ATT&CK, and Security Reporting.
