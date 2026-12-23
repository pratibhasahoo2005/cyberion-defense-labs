# Incident Case Report 01 — Suspicious PowerShell Payload Execution and Archive Staging

## 1. Case details

| Field | Value |
|---|---|
| Case ID | CDL-IR-001 |
| Dataset | OTRF Security-Datasets / Mordor — APT29 Windows Day 1 |
| Host context | Windows endpoint represented in the dataset |
| Account context | SYSTEM in the reviewed process and file events |
| Investigation window | 2020-05-01, approximately 22:56–23:16 in EventTime |
| Priority | High investigation priority |
| Status | Suspicious activity identified; impact and exfiltration not confirmed |

## 2. Executive summary

Review of process-creation and file-creation telemetry identified suspicious PowerShell behaviour, including a command that reads pixel data from a PNG image, reconstructs script-like content, and executes it through PowerShell's `IEX` mechanism. Related activity includes archive-like files in the user's AppData directory and use of a temporary RAR executable with a password-protection option.

The evidence supports suspicious script execution and archive staging. It does not establish that the archives contained sensitive data, that data was successfully collected, or that any archive was transferred outside the host.

## 3. Scope and data sources

The investigation used the OTRF APT29 Windows Day 1 JSON event dataset (196,081 events). Reviewed telemetry included:
- Event ID 1 — process creation.
- Event ID 11 — file creation.
- Process image, command line, parent process, process GUID, account and timestamps.

The investigation was performed against the supplied dataset. No live endpoint, memory image, archive contents, or packet capture was available for this case.

## 4. Key evidence and timeline

### Finding A — Draft.Zip

- EventTime: 2020-05-01 22:56:18.
- Event ID: 11 (file creation).
- Process: `C:\windows\System32\WindowsPowerShell\v1.0\powershell.exe`.
- Target: `C:\Users\pbeesly\AppData\Roaming\Draft.Zip`.
- Account: SYSTEM; PID 5944.
- Parent: `cmd.exe`.

**Assessment:** The file creation is an investigation lead. The recorded command line is only `powershell`, so intent cannot be established from this event alone.

### Finding B — OfficeSupplies.7z and image-based script execution

- Process creation time: 2020-05-01 23:05:24.
- File creation time: 2020-05-01 23:08:35.270.
- Target: `C:\Users\pbeesly\AppData\Roaming\OfficeSupplies.7z`.
- Process: PowerShell, PID 3852, Process GUID `{47ab858c-e374-5eac-d803-000000000400}`.
- Account: SYSTEM.
- Parent command line: hidden/non-interactive PowerShell with execution-policy bypass; uses .NET `System.Drawing.Bitmap` to read `C:\Users\pbeesly\Downloads\monkey.png`, extracts bytes from image pixels, and invokes `IEX` on reconstructed content.

**Assessment:** High-interest suspicious behaviour. The command structure is consistent with image-based payload reconstruction and execution. The file extension alone does not prove that the created 7z file is a valid archive or that its contents were transferred.

### Finding C — working.zip and Rar.exe

- PowerShell file creation time: 2020-05-01 23:16:00.353.
- Target: `C:\Users\pbeesly\AppData\Roaming\working.zip`.
- PowerShell PID 4876; parent process: `C:\Windows\Temp\python.exe`.
- Related process at 23:16:19: `C:\Windows\Temp\Rar.exe`.
- RAR command used the `-hp` password-protection option to create `C:\Users\pbeesly\Desktop\working.zip` from the AppData archive.

The password argument is intentionally omitted.

**Assessment:** Suspicious archive staging. The telemetry does not show the archive contents or prove transfer to another system.

## 5. Detection results

| Detection | Dataset result | Analyst interpretation |
|---|---:|---|
| PowerShell AppData file creation | 8 matches | Broad hunting lead; includes benign-looking paths |
| PowerShell image/pixel payload execution | 1 match | High-interest behaviour |
| WinRAR password-protected archive | 1 match | Archive utility behaviour observed |

The AppData file-creation rule is broad and should not be treated as a stand-alone malware verdict. Correlation with process command lines and archive activity provides stronger investigative context.

## 6. MITRE ATT&CK mapping

| Technique | Name | Evidence |
|---|---|---|
| T1059.001 | PowerShell | PowerShell process execution and `IEX` |
| T1027.003 | Steganography | Script-like bytes reconstructed from PNG pixel data |
| T1560.001 | Archive via Utility | RAR executable invoked with password-protection option |

These mappings describe observed behaviours and investigative leads; they do not establish the full attack lifecycle.

## 7. Impact assessment

**Confirmed from available telemetry**
- Suspicious PowerShell command behaviour.
- File creation in the user's AppData directory.
- RAR utility execution with password-protection option.

**Not established**
- Contents or sensitivity of the created archives.
- Successful data collection or exfiltration.
- Persistence, command-and-control, or impact on other hosts.
- Whether the activity was authorized in the represented environment.

## 8. Recommended response actions

1. Preserve relevant endpoint logs and collect the original files for controlled forensic review.
2. Recover PowerShell script-block and module logging, if available.
3. Calculate hashes and inspect signatures and metadata of `monkey.png`, the archive files, and `Rar.exe`.
4. Review file-access and network telemetry for the same process GUIDs and time window.
5. Validate whether SYSTEM-context PowerShell and executables under `C:\Windows\Temp` are expected.
6. If this were a live incident, isolate the endpoint only under the organization's incident-response policy and preserve evidence before remediation.

## 9. Lessons and detection improvements

- Tune the broad AppData file-creation rule to reduce noise.
- Correlate suspicious PowerShell command-line features with image reads, file writes, and subsequent archive utility execution.
- Retain false-positive notes for legitimate administrative scripts and archive operations.
- Do not classify archive creation as exfiltration without supporting network or destination evidence.

## 10. Final analyst conclusion

The available telemetry supports a suspicious PowerShell payload-execution and archive-staging investigation. The strongest evidence is the PowerShell command that reconstructs content from PNG pixel data and executes it. Successful collection or exfiltration is not proven. Further endpoint and network evidence is required before assigning confirmed incident impact.

---
Prepared for Cyberion Defense Labs. Password values and other credential material are excluded.
