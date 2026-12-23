# MITRE ATT&CK Coverage Matrix

## Scope and interpretation

This matrix maps the project's 15 Sigma rules, two threat hunts, and custom Python correlation analytics to MITRE ATT&CK Enterprise techniques. It distinguishes **implemented detection/hunt coverage** from **review-only techniques**. A technique listed for review is not evidence that the dataset contains that behavior.

The source dataset is the OTRF Mordor APT29 Windows Day 1 telemetry file `apt29_evals_day1_manual_2020-05-01225525.json` (196,081 JSONL records; 0 invalid records in the project parser). Mappings are analyst hypotheses based on observed event fields and process behavior, not proof of adversary attribution.

## Coverage matrix

| ATT&CK tactic | Technique | Technique name | Project evidence / analytic | Coverage status and caveat |
|---|---|---|---|---|
| Credential Access | T1003.001 | LSASS Memory | `process-access.yml`; Event ID 10 | Implemented. Access telemetry is a detection lead; validate process identity and access rights before concluding credential dumping. |
| Credential Access | T1552.001 | Credentials In Files | Hunt review of command lines and file activity | Review-only. No confirmed credential file discovery or collection is claimed. |
| Execution | T1059.001 | PowerShell | PowerShell execution, hidden/bypass rule, image-decoding behavior | Implemented. PowerShell use alone is not malicious; investigate script content, parent process, and context. |
| Execution | T1059.003 | Windows Command Shell | Process creation telemetry and parent-child context | Review-only. No dedicated validated rule is claimed for this technique. |
| Execution | T1059.006 | Python | Python process and network correlation | Implemented hunt/correlation. Python network activity is suspicious in context, not inherently malicious. |
| Execution | T1047 | Windows Management Instrumentation | Process and system telemetry reviewed | Review-only. No confirmed WMI execution identified in the documented findings. |
| Execution | T1204.002 | Malicious File | `programdata-process-execution.yml` | Heuristic mapping only. Execution from ProgramData is not proof that the file is malicious or that a user was tricked. |
| Defense Evasion | T1027.003 | Steganography | `powershell-image-payload-execution.yml`; image pixel decoding followed by IEX | Implemented hunt/rule. Strong suspicious behavior; decoded payload was not independently recovered in this project. |
| Defense Evasion | T1027.004 | Compile After Delivery | `powershell-csharp-compiler.yml`; PowerShell-launched C# compiler | Implemented. Compilation context should be checked; developer activity can be benign. |
| Defense Evasion | T1564.003 | Hidden Window | `hidden-powershell-bypass.yml` | Implemented. Hidden window plus execution-policy bypass increases suspicion but is not conclusive alone. |
| Defense Evasion | T1218.011 | Rundll32 | `rundll32-webdav-client-execution.yml` | Implemented. Validate DLL/function arguments and network context. |
| Defense Evasion | T1222.001 | Windows File and Directory Permissions Modification | `powershell-take-ownership-privilege.yml` | Investigation lead only. SeTakeOwnershipPrivilege use does not prove that an object permission was changed. |
| Defense Evasion | T1112 | Modify Registry | Registry telemetry review | Review-only. Run-key activity is mapped separately to persistence; no broad registry-modification claim is made. |
| Persistence | T1547.001 | Registry Run Keys / Startup Folder | `registry-run-key-modification.yml` | Implemented. Observed changes may be legitimate Windows components; validate the value and associated binary. |
| Persistence | T1053.005 | Scheduled Task | `scheduled-task-modification.yml` | Implemented. Most observed task changes appeared consistent with built-in tasks; low severity and review required. |
| Persistence | T1543.003 | Windows Service | `automatic-service-installation.yml` | Implemented. One service-installation event was observed; it is not confirmed malicious. |
| Persistence | T1547.009 | Shortcut Modification | File and process telemetry reviewed | Review-only. No confirmed shortcut persistence is claimed. |
| Lateral Movement | T1021.002 | SMB/Windows Admin Shares | `explicit-credentials-smb-access.yml`; PsExec hunt and correlation | Implemented. SMB explicit-credential events and PsExec context support investigation; credentials are redacted. |
| Lateral Movement | T1021.001 | Remote Desktop Protocol | Network and process telemetry reviewed | Review-only. No confirmed RDP lateral movement is claimed. |
| Lateral Movement | T1569.002 | Service Execution | `psexec-remote-service-execution.yml`; PSEXESVC service execution | Implemented. Service execution is correlated with PsExec evidence; assess host and account context. |

## Summary by coverage type

- **Implemented rule, hunt, or correlation mapping:** 14 techniques.
- **Review-only / no confirmed technique claim:** 6 techniques.
- **Tactics represented:** Credential Access, Execution, Defense Evasion, Persistence, and Lateral Movement.

“Implemented” means the project contains an analytic or documented investigation mapped to the technique. It does not mean every event matching the analytic is malicious, nor that the technique is conclusively attributed to APT29.

## Analyst limitations

1. ATT&CK mappings describe behavior, not actor attribution. The dataset label does not independently prove that every event was generated by a real APT29 intrusion.
2. Some rules are intentionally heuristic. In particular, ProgramData execution, privilege-use events, registry changes, scheduled-task changes, and service installation require contextual triage.
3. A technique may be present in the matrix as review-only to make telemetry coverage gaps visible. These rows must not be counted as detections.
4. The project does not claim data exfiltration. Network connections to `192.168.0.4:8443` are documented as correlated network activity requiring further investigation.
5. Passwords and credential arguments must remain redacted in all reports and public repository artifacts.

## Validation and maintenance

Before adding a new technique to implemented coverage:
- Identify the exact event records and required fields.
- Validate the Sigma rule or Python analytic against the dataset.
- Record match counts and representative sanitized evidence.
- Document false positives, severity, and confidence.
- Update this matrix only after validation; retain review-only status where evidence is insufficient.
