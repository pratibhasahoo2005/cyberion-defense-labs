# APT29 Day 1 Threat-Hunting Note: PowerShell Steganography and Archive Staging

## 1. Investigation summary

**Dataset:** OTRF Security-Datasets / Mordor — APT29 Windows Day 1  
**Telemetry:** Sysmon-style JSON events, including process creation (Event ID 1) and file creation (Event ID 11)  
**Account observed:** SYSTEM  
**Status:** Suspicious activity identified; further corroboration required.

This investigation followed three PowerShell file-creation alerts produced by the rule `powershell-appdata-file-creation.yml`. The alert returned eight matches in 196,081 events. Review of related process-creation records identified a high-interest PowerShell command that reads bytes from `monkey.png`, reconstructs a script-like payload, and executes it with `IEX`. A separate process chain created `working.zip` and invoked `Rar.exe` with a password option to create an archive on the Desktop.

These observations are consistent with suspicious script execution and archive staging. They do **not**, by themselves, prove successful collection or exfiltration of data.

## 2. Evidence reviewed

### Finding A — Draft.Zip

| Field | Value |
|---|---|
| Event time | 2020-05-01 22:56:18 (EventTime) |
| UTC time in event | 2020-05-02 02:56:18.032 |
| Event ID | 11 — File creation |
| Process | `C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Target file | `C:\Users\pbeesly\AppData\Roaming\Draft.Zip` |
| Account | SYSTEM |
| Process ID | 5944 |
| Process GUID | `{47ab858c-e14e-5eac-ac03-000000000400}` |
| Parent process | `C:\windows\system32\cmd.exe` |
| Process command line | `powershell` |

**Assessment:** Context is incomplete. PowerShell created an archive-like file in a user profile while running as SYSTEM, but the observed command line is too limited to establish intent. Treat as an investigation lead, not a confirmed malicious action.

### Finding B — OfficeSupplies.7z and image-based script execution

| Field | Value |
|---|---|
| Process creation time | 2020-05-01 23:05:24 |
| File creation time | 2020-05-01 23:08:35.270 (UTC field: 2020-05-02 03:08:35.270) |
| Process | `C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe` |
| Target file | `C:\Users\pbeesly\AppData\Roaming\OfficeSupplies.7z` |
| Account | SYSTEM |
| Process ID | 3852 |
| Process GUID | `{47ab858c-e374-5eac-d803-000000000400}` |
| Parent process | PowerShell |
| Parent command line | Hidden/non-interactive PowerShell with `-ep bypass`; uses .NET `System.Drawing.Bitmap` to read `C:\Users\pbeesly\Downloads\monkey.png`, extracts bytes from image pixels, then invokes `IEX` on the reconstructed content. |

**Assessment:** High-interest suspicious behaviour. The command reads image pixel data to reconstruct content and executes the resulting text in PowerShell. This is consistent with image-based steganographic payload execution. The observed file creation of `OfficeSupplies.7z` is associated with the same process GUID; do not assume the file extension alone proves it is a valid archive or that its contents were exfiltrated.

### Finding C — working.zip and Rar.exe

| Field | Value |
|---|---|
| PowerShell process creation time | 2020-05-01 23:15:48 |
| PowerShell file creation time | 2020-05-01 23:16:00.353 (UTC field: 2020-05-02 03:16:00.353) |
| PowerShell process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| PowerShell parent | `C:\Windows\Temp\python.exe` |
| Target created | `C:\Users\pbeesly\AppData\Roaming\working.zip` |
| Account | SYSTEM |
| Process ID | 4876 |
| Process GUID | `{5aa8ec29-e5e4-5eac-7a03-000000000400}` |

A related process was created at 23:16:19:

- Image: `C:\Windows\Temp\Rar.exe`
- Command line: `"C:\Windows\Temp\Rar.exe" a -hp[redacted] C:\Users\pbeesly\Desktop\working.zip C:\Users\pbeesly\AppData\Roaming\working.zip`
- Parent: PowerShell
- Account: SYSTEM
- Process ID: 188
- Process GUID: `{5aa8ec29-e603-5eac-7b03-000000000400}`

The password value is deliberately redacted from this report.

**Assessment:** Suspicious archive staging. A temporary-directory RAR executable packaged the AppData archive into a Desktop archive using a password-protection option. The telemetry shown does not establish what data was included or whether the resulting archive was transferred outside the host.

## 3. MITRE ATT&CK mapping

| Technique | Name | Evidence | Confidence |
|---|---|---|---|
| T1059.001 | PowerShell | PowerShell process execution and script execution through `IEX` | High |
| T1027.003 | Steganography | Script-like bytes reconstructed from pixel data in `monkey.png` | High |
| T1560.001 | Archive via Utility | `Rar.exe` invoked to create a password-protected archive | Moderate; archive activity observed, collected-data context not established |

References:
- [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [T1027.003 — Steganography](https://attack.mitre.org/techniques/T1027/003/)
- [T1560.001 — Archive via Utility](https://attack.mitre.org/techniques/T1560/001/)

## 4. Investigation conclusion

The strongest observed indicator is the PowerShell process that decodes data from a PNG image and executes the reconstructed content. The later process chain involving Python, PowerShell, `working.zip`, and `Rar.exe` shows archive creation and password-protected packaging behaviour.

**Conclusion:** Suspicious execution and archive-staging activity is supported by the reviewed telemetry. Successful data collection, persistence, command-and-control communication, or exfiltration has not been established from these events alone.

## 5. Recommended follow-up checks

1. Review PowerShell Operational events (especially script-block logging, where available) around the process times to recover the executed script content.
2. Inspect file creation, file access, and process events for `monkey.png`, `Draft.Zip`, `OfficeSupplies.7z`, and both `working.zip` paths.
3. Correlate network-connection telemetry (for example, Sysmon Event ID 3) for the same process GUIDs and nearby time window.
4. Inspect the contents and metadata of the archives in a controlled analysis environment; do not execute extracted content.
5. Determine whether the SYSTEM context and use of executables from `C:\Windows\Temp` are expected in the environment.

## 6. Detection-engineering improvement

The current AppData file-creation rule is broad and returned eight matches, including benign-looking Recent-folder, Crypto, and NuGet paths. Retain it as a hunting lead only until tuning is complete. A stronger analytic should correlate:
- PowerShell process creation and suspicious command-line features (hidden/non-interactive execution, execution-policy bypass, image/pixel decoding, or `IEX`);
- file creation in user-writable or staging directories; and
- subsequent archive utility execution with password-protection/compression arguments.

Do not label every PowerShell write to AppData as malicious. Tune against this dataset and document benign matches and expected administrative activity.

---
Prepared for Cyberion Defense Labs. Evidence is derived from the analyst-provided output for the OTRF APT29 Windows Day 1 dataset. Dates are preserved as emitted by the dataset fields; EventTime and UtcTime are shown separately.
