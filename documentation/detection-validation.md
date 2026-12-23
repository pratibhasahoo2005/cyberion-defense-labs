# Cyberion Defense Labs — Detection Validation

## 1. Overview

- Dataset: OTRF Mordor APT29 Windows Day 1
- Dataset size: 196,081 events
- JSON parsing: 196,081 valid events; 0 invalid lines
- Sigma rules: 15
- Sigma syntax/condition validation: 15 rules passed
- Dataset matching: all 15 rules tested against the supplied telemetry

A rule match is an investigation lead, not proof of malicious activity. Match counts are event counts, not unique incidents.

## 2. Rule inventory and test results

| # | Rule | Dataset result | ATT&CK mapping |
|---:|---|---:|---|
| 1 | [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | 326 matches | T1003.001 |
| 2 | [ProgramData Process Execution](../detection-rules/programdata-process-execution.yml) | 1 match | T1204.002 (provisional; review mapping) |
| 3 | [PowerShell AppData File Creation](../detection-rules/powershell-appdata-file-creation.yml) | 8 matches | T1059.001 (contextual) |
| 4 | [PowerShell Image Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | 1 match | T1027.003, T1059.001 |
| 5 | [WinRAR Password-Protected Archive](../detection-rules/winrar-password-protected-archive.yml) | 1 match | T1560.001 |
| 6 | [Hidden PowerShell Bypass](../detection-rules/hidden-powershell-bypass.yml) | 1 match | T1059.001, T1564.003 |
| 7 | [Rundll32 WebDAV Client Execution](../detection-rules/rundll32-webdav-client-execution.yml) | 5 matches | T1218.011 |
| 8 | [PsExec Remote Service Execution](../detection-rules/psexec-remote-service-execution.yml) | 8 matches | T1021.002, T1569.002 |
| 9 | [PowerShell C# Compiler](../detection-rules/powershell-csharp-compiler.yml) | 2 matches | T1027.004 |
| 10 | [Python Suspicious Network Connection](../detection-rules/python-suspicious-network-connection.yml) | 348 matches from 1,230 Event ID 3 events | T1571 (provisional) |
| 11 | [Registry Run Key Modification](../detection-rules/registry-run-key-modification.yml) | 2 matches | T1547.001 |
| 12 | [Automatic Service Installation](../detection-rules/automatic-service-installation.yml) | 1 match | T1543.003 |
| 13 | [Scheduled Task Modification](../detection-rules/scheduled-task-modification.yml) | 14 matches | T1053.005 |
| 14 | [Explicit Credentials SMB Access](../detection-rules/explicit-credentials-smb-access.yml) | 4 matches from 15 Event ID 4648 events | T1021.002 |
| 15 | [PowerShell SeTakeOwnershipPrivilege Use](../detection-rules/powershell-take-ownership-privilege.yml) | 4 matches from 55 Event ID 4674 events | T1222.001 (investigation lead only) |

All 15 rules passed the recorded Sigma CLI syntax and condition checks with zero errors, condition errors, or issues. Dataset tests used the direct pySigma Python matcher for Rules 10, 14, and 15 because the Sigma CLI match command selected zero rules for this JSONL/log-source configuration. Those CLI outputs were not treated as zero detections.

## 3. Key investigation notes

### PowerShell image-based payload and archive staging

The PowerShell image-payload rule matched one process-creation event using .NET Bitmap and GetPixel operations against `monkey.png`, followed by reconstructed content being passed to `IEX`. Related telemetry showed archive creation in AppData and later WinRAR use with a password-protection option. The archive password is intentionally not reproduced in this public report. The evidence supports a suspicious payload-staging investigation; it does not establish archive contents or successful exfiltration.

See [APT29 PowerShell and archive-staging hunt](../threat-hunting/apt29-day1-powershell-steganography-archive-staging.md).

### PsExec and Python network activity

The PsExec rule matched eight process-creation events: four PsExec client launches targeting `\\NASHUA` and four `PSEXESVC.exe` processes. The Python network rule matched 348 initiated connections from `C:\Windows\Temp\python.exe` to `192.168.0.4:8443`. Process telemetry linked the Python process to a parent Python process launched by `PSEXESVC.exe`.

This provides process-and-network correlation in the dataset. It does not prove command-and-control, protocol identity, or data exfiltration. Credentials and passwords are redacted from public project materials.

See [APT29 PsExec remote-service hunt](../threat-hunting/apt29-day1-psexec-remote-service-execution.md).

### Explicit-credential SMB access

The direct matcher examined 15 Security Event ID 4648 records and returned four matches targeting `cifs/NASHUA` over port 445. This supports an explicit-credential SMB-access finding, not proof of credential theft. Correlate source and destination host logs, account authorization, and process lineage.

### PowerShell privilege use

The direct matcher examined 55 Security Event ID 4674 records and returned four PowerShell matches containing `SeTakeOwnershipPrivilege` at `2020-05-01 23:08:51`. The objects included named session objects and a dash placeholder. The events occurred near other PowerShell activity and merit correlation with process lineage, script-block logs, and object-access events.

The T1222.001 mapping is provisional: the rule detects privilege use, not a confirmed ownership or permissions change.

### Other notable detections and tuning

- LSASS access: 326 matches; legitimate security and endpoint tools may access LSASS. Review source process, account, and access details.
- ProgramData execution: one match; the path is unusual, but path location alone does not establish malicious execution.
- PowerShell AppData file creation: eight matches; includes benign-looking application and user files. Tune with process, filename, and parent context.
- Rundll32 WebDAV: five matches; verify destination, process lineage, and related network activity.
- C# compiler: two matches; dynamic compilation can also be legitimate developer or installer activity.
- Registry Run key: two matches associated with a Windows Defender-related key; assessed as likely legitimate in this dataset.
- Automatic service installation: one `javamtsup` service installed by user `pbeesly`, with automatic start and LocalSystem account. Verify signature, hash, installer, and software inventory; not confirmed malware.
- Scheduled task modification: 14 matches, many involving Windows maintenance tasks and machine accounts. Validate task XML, author, executable path, and initiating account.

## 4. False positives and limitations

1. Administrative PowerShell, PsExec, compiler, archive, and credential use can be legitimate.
2. Security products may access LSASS or modify registry locations.
3. Windows servicing and management can modify services and scheduled tasks.
4. Network port and private-IP indicators are dataset-specific; baseline the environment before deployment.
5. Some ATT&CK mappings are provisional or contextual and need stronger evidence.
6. The dataset is a controlled evaluation environment and may not represent production telemetry.
7. Event matches do not equal unique incidents and should not be summed as an attack count.

## 5. Reproducibility

Run these commands from the project root in PowerShell:

```powershell
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules
python scripts/test_sigma_network_rule.py
python scripts/test_sigma_explicit_credentials.py
python scripts/test_sigma_take_ownership_rule.py
```

The raw 367 MB dataset is intentionally excluded from GitHub. Follow [dataset setup instructions](../datasets/README.md) to obtain it.

## 6. Conclusion

The project contains 15 Sigma rules that passed syntax validation and were tested against the OTRF APT29 Windows Day 1 telemetry. The detections cover process access, PowerShell, archive creation, remote execution, network connections, registry changes, service installation, scheduled tasks, SMB authentication, and privilege use.

The results provide a foundation for detection engineering and threat hunting. Correlation, environment-specific tuning, and analyst review are required before production deployment.
