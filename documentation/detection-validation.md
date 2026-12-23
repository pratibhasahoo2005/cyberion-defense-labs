# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Windows Scheduled Task Definition Modification](../detection-rules/scheduled-task-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 14 matches across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

### Automatic LocalSystem service installation

The rule passed Sigma CLI validation with zero errors, condition errors, or issues and matched one Security Event ID 4697 record in 196,081 events. The matching service was `javamtsup`, installed by `pbeesly`, with service image path `C:\\Windows\\System32\\javamtsup.exe`, automatic start type (`2`), and LocalSystem service account. The observation warrants investigation, but the service name and path alone do not prove maliciousness. Verify file signature, hash, parent installer, software inventory, and host change records.

The rule excludes machine accounts whose subject usernames end in `# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

. Legitimate software and security-product installations can still match; tune against the local baseline.

ATT&CK reference:
- [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/)

### Scheduled task definition modification

The rule passed Sigma CLI validation with zero errors, condition errors, or issues and matched 14 Security Event ID 4702 records in 196,081 events. Review of the supplied examples showed Windows Group Policy, Software Protection Platform, Update Orchestrator, and PushToInstall task definitions updated under machine accounts such as `SCRANTON# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Windows Scheduled Task Definition Modification](../detection-rules/scheduled-task-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 14 matches across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

### Automatic LocalSystem service installation

The rule passed Sigma CLI validation with zero errors, condition errors, or issues and matched one Security Event ID 4697 record in 196,081 events. The matching service was `javamtsup`, installed by `pbeesly`, with service image path `C:\\Windows\\System32\\javamtsup.exe`, automatic start type (`2`), and LocalSystem service account. The observation warrants investigation, but the service name and path alone do not prove maliciousness. Verify file signature, hash, parent installer, software inventory, and host change records.

The rule excludes machine accounts whose subject usernames end in `# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

. Legitimate software and security-product installations can still match; tune against the local baseline.

ATT&CK reference:
- [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/)

, `NEWYORK# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Windows Scheduled Task Definition Modification](../detection-rules/scheduled-task-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 14 matches across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

### Automatic LocalSystem service installation

The rule passed Sigma CLI validation with zero errors, condition errors, or issues and matched one Security Event ID 4697 record in 196,081 events. The matching service was `javamtsup`, installed by `pbeesly`, with service image path `C:\\Windows\\System32\\javamtsup.exe`, automatic start type (`2`), and LocalSystem service account. The observation warrants investigation, but the service name and path alone do not prove maliciousness. Verify file signature, hash, parent installer, software inventory, and host change records.

The rule excludes machine accounts whose subject usernames end in `# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

. Legitimate software and security-product installations can still match; tune against the local baseline.

ATT&CK reference:
- [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/)

, and `NASHUA# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Windows Scheduled Task Definition Modification](../detection-rules/scheduled-task-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 14 matches across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

### Automatic LocalSystem service installation

The rule passed Sigma CLI validation with zero errors, condition errors, or issues and matched one Security Event ID 4697 record in 196,081 events. The matching service was `javamtsup`, installed by `pbeesly`, with service image path `C:\\Windows\\System32\\javamtsup.exe`, automatic start type (`2`), and LocalSystem service account. The observation warrants investigation, but the service name and path alone do not prove maliciousness. Verify file signature, hash, parent installer, software inventory, and host change records.

The rule excludes machine accounts whose subject usernames end in `# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed | Completed | 1 match across 196,081 events |
| [Password-Protected Archive Creation with WinRAR](../detection-rules/winrar-password-protected-archive.yml) | Passed | Completed | 1 match across 196,081 events |
| [Suspicious Hidden PowerShell with Execution Policy Bypass](../detection-rules/hidden-powershell-bypass.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [Suspicious Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 5 matches across 196,081 events |
| [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [Suspicious CSharp Compiler Launched by PowerShell](../detection-rules/powershell-csharp-compiler.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Suspicious Python Network Connection to Port 8443](../detection-rules/python-suspicious-network-connection.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed via pySigma Python matcher | 348 matches from 1,230 network events (196,081 total events in dataset) |
| [Windows Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 2 matches across 196,081 events |
| [Automatic LocalSystem Service Installed by User Account](../detection-rules/automatic-service-installation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |

All detection rules listed above passed Sigma CLI syntax validation with zero reported errors, condition errors, or issues. Rule 10's dataset test used the direct pySigma Python matcher because the Sigma CLI match command reported zero rules selected for this JSONL log-source configuration; the direct matcher loaded one rule and returned 348 matches from 1,230 network events.

### Hidden PowerShell with execution-policy bypass

The rule matched one Sysmon Event ID 1 record where PowerShell was launched with `-ep bypass` and `-window hidden`. The command line also contained image-pixel decoding and `IEX` behaviour documented in the APT29 hunt note. These arguments are suspicious in context but may also occur in approved automation; investigate the full process chain before assigning an incident verdict.

### Rundll32 WebDAV client execution

The rule matched five Sysmon Event ID 1 records in 196,081 events. Each record showed `rundll32.exe` invoking `davclnt.dll,DavSetCookie` with the same WebDAV URL, `http://192.168.0.4/webdav`. The repeated command line is a useful pivot for timeline and network correlation; five matches should not automatically be counted as five separate incidents. WebDAV activity can be legitimate, so verify destination ownership, related network events, initiating process, user context, and adjacent file activity before classifying the behaviour.

ATT&CK reference:
- [T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)

### PsExec remote service execution

The rule matched eight Sysmon Event ID 1 records: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes launched by `services.exe`. This indicates repeated remote service-execution activity in the dataset. The command line contained a credential, which is redacted from the public project. PsExec has legitimate administrative uses; validate authorization, logon records and destination-host service logs. See [the PsExec threat-hunting note](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

ATT&CK references:
- [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
- [T1569.002 — Service Execution](https://attack.mitre.org/techniques/T1569/002/)

### PowerShell-launched C# compiler

The rule matched two Sysmon Event ID 1 records in 196,081 events. Both show `csc.exe` launched by PowerShell with a temporary response file ending in `.cmdline`. This is consistent with dynamic compilation and merits investigation in the APT29 process chain. The compiler can also be used legitimately by software installation and developer automation, so inspect the response-file content, output DLLs, parent PowerShell script, and surrounding events before assigning malicious intent.

ATT&CK reference:
- [T1027.004 — Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/)

### Python network connection to port 8443

The rule passed Sigma syntax validation with zero errors, condition errors, or issues. The Sigma CLI `match` command did not select the rule for JSONL matching in this environment (it reported `0 rules`), so that command's output was not treated as a test result. A direct pySigma Python matcher test loaded one rule and examined 1,230 Sysmon Event ID 3 network events; it returned 348 matches. The field inspection confirmed the matched values are strings in this dataset, including `DestinationPort: "8443"` and `Initiated: "true"`.

All 348 matching events used `C:\\Windows\\Temp\\python.exe` to initiate TCP connections to `192.168.0.4:8443`. A matching process GUID was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Process telemetry showed this Python process was a child of another Python process (PID 2952), which itself was launched by `PSEXESVC.exe`. This establishes a process-and-network correlation in the supplied telemetry. It does not prove the protocol was HTTPS, that the traffic was command-and-control, or that data was exfiltrated. Port 8443 and the private destination IP are dataset-specific indicators and should be adapted to local baselines.

ATT&CK mapping used provisionally:
- [T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/). Confirm the application protocol and environment baseline before making a final technique attribution; port 8443 alone is not proof of malicious traffic.

Reproduce the Python matcher test with:
```powershell
python scripts/test_sigma_network_rule.py
```

### Windows Registry Run key modification

The rule passed Sigma CLI syntax validation with zero errors, condition errors, or issues and returned two matches in 196,081 events. Both were under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\WindowsDefender`: one Event ID 13 value-set event and one Event ID 12 registry-object event. Earlier event inspection identified `MsMpEng.exe` (Windows Defender) as the process associated with this Run-key activity. These matches are therefore assessed as likely legitimate security-software activity in this dataset, not as a confirmed persistence incident. Validate the signing, file path, hash, and change context in a real environment.

ATT&CK reference:
- [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)

. Legitimate software and security-product installations can still match; tune against the local baseline.

ATT&CK reference:
- [T1543.003 — Windows Service](https://attack.mitre.org/techniques/T1543/003/)

. These are treated as administrative/operating-system task changes in the reviewed sample, not confirmed malicious persistence. Validate task XML, author, executable path, principal, trigger, and initiating account before escalation.

ATT&CK reference:
- [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)

## Analyst notes

### LSASS process access

The rule matched Sysmon Event ID 10 records where `TargetImage` ends with `lsass.exe`. The 326 matches should be triaged using the source process image, account, host, access details, and surrounding events. Legitimate security and endpoint monitoring software can access LSASS, so a match alone is not proof of credential dumping.

### ProgramData process execution

The rule matched one Sysmon Event ID 1 record with an image path under `C:\ProgramData\`. The observed path was:

`C:\ProgramData\victim\â€®cod.3aka3.scr`

This unusual executable path warrants investigation, but the rule is a heuristic. The path alone does not establish user execution or malicious intent. Review the ATT&CK mapping and surrounding process and user context before promoting the rule.

### PowerShell file creation in AppData Roaming

The rule matched eight Sysmon Event ID 11 records where PowerShell created files beneath the user's AppData Roaming directory. Matches included `Draft.Zip`, `OfficeSupplies.7z`, `working.zip`, Recent/CustomDestinations files, and Crypto/NuGet-related paths. The broad rule includes benign-looking activity and should be treated as a hunting lead, not a standalone malicious verdict.

The archive-related matches were investigated further. The `OfficeSupplies.7z` process GUID was associated with a PowerShell command that read image pixel data from `monkey.png` and invoked `IEX` on reconstructed content. The `working.zip` activity was followed by `Rar.exe` packaging the archive with a password option. See [the APT29 threat-hunting note](../threat-hunting/apt29-day1-powershell-steganography-archive-staging.md).

### PowerShell image-based payload execution

The rule returned one match in 196,081 events. The matching Event ID 1 command line used .NET `System.Drawing.Bitmap` and `GetPixel` to read bytes from `monkey.png`, reconstruct content, and invoke `IEX`. This is a high-interest match consistent with image-based payload execution. It is not, by itself, proof of the full payload's intent or impact.

ATT&CK references:
- [T1027.003 — Steganography](https://attack.mitre.org/techniques/T1027/003/)
- [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)

### WinRAR password-protected archive creation

The rule returned one match in 196,081 events. The matching Event ID 1 record showed `C:\Windows\Temp\Rar.exe` launched with a `-hp` password-protection argument to create `C:\Users\pbeesly\Desktop\working.zip` from an AppData archive. This supports the observed archive-staging investigation lead. It does not establish the archive contents or successful exfiltration.

ATT&CK reference:
- [T1560.001 — Archive via Utility](https://attack.mitre.org/techniques/T1560/001/)

## Reproducible commands

Run from the project root (PowerShell):

```powershell
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/process-access.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/programdata-process-execution.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/powershell-appdata-file-creation.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/powershell-image-payload-execution.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/winrar-password-protected-archive.yml

& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/process-access.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_access
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/programdata-process-execution.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/powershell-appdata-file-creation.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category file_event
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/powershell-image-payload-execution.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/winrar-password-protected-archive.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
```

## Interpretation

A match means the telemetry satisfied the rule's selection criteria. It is an investigation lead, not a confirmed incident verdict. Analysts must review parent/child process chains, account, host, command line, file context, timestamps, and related network or script-block events before assigning a final classification.


### Explicit credentials used for SMB network share access

The rule passed Sigma CLI validation with zero errors, zero condition errors, and zero issues. The direct pySigma matcher examined all 15 Windows Security Event ID 4648 records and returned **4 matches** across the 196,081-event dataset. Each match satisfied the explicit-credential, CIFS target, and SMB port criteria. The four records showed account `pbeesly`, target `cifs/NASHUA`, source address `10.0.1.6`, and destination port `445`.

The Sigma CLI `match` command reported `0 rules` for this JSONL log-source configuration, so its output was not treated as a dataset test result. The direct pySigma matcher loaded one rule and produced the four matches. Reproduce the test with:

```powershell
python scripts/test_sigma_explicit_credentials.py
```

This detection is a lateral-movement investigation lead mapped to [T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/). Explicit-credential events and PsExec can be legitimate. Correlate source and destination host logs, account authorization, process lineage, and approved administration activity before classifying the events. The rule deliberately excludes local explicit-credential events that do not target a CIFS share over SMB.
### PowerShell use of SeTakeOwnershipPrivilege

The rule passed Sigma CLI validation with zero errors, zero condition errors, and zero issues. The direct pySigma matcher examined 55 Security Event ID 4674 records and returned **4 matches**. All four matched records were generated by PowerShell at `2020-05-01 23:08:51` and contained `SeTakeOwnershipPrivilege`. The object values included named session objects and a dash placeholder.

These events occurred near other suspicious PowerShell activity in the dataset and should be correlated with the process timeline, parent process, script-block telemetry, and object access records. The privilege-use event alone does not prove that an ownership change occurred or that the activity was malicious. Authorized administration and system maintenance are possible false positives.

The mapping to [T1222.001 — Windows File and Directory Permissions Modification](https://attack.mitre.org/techniques/T1222/001/) is an investigation lead, not a confirmed technique attribution: this rule detects privilege use, not a successful permissions or ownership modification.

Reproduce the test with:

```powershell
python scripts/test_sigma_take_ownership_rule.py
```
