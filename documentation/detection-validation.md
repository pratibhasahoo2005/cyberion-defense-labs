# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 8 matches across 196,081 events |
| [PowerShell Image-Based Payload Execution](../detection-rules/powershell-image-payload-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |

## Analyst notes

### LSASS process access

The rule matched Sysmon Event ID 10 records where `TargetImage` ends with `lsass.exe`. The 326 matches should be triaged using the source process image, account, host, access details, and surrounding events. Legitimate security and endpoint monitoring software can access LSASS, so a match alone is not proof of credential dumping.

### ProgramData process execution

The rule matched one Sysmon Event ID 1 record with an image path under `C:\ProgramData\`. The observed path was:

`C:\ProgramData\victim\â€®cod.3aka3.scr`

This unusual executable path warrants investigation, but the rule is a heuristic. The path alone does not establish user execution or malicious intent. Review the ATT&CK mapping and surrounding process and user context before promoting the rule.

### PowerShell file creation in AppData Roaming

The rule matched eight Sysmon Event ID 11 records where PowerShell created files beneath the user's AppData Roaming directory. The matches included:

- `Draft.Zip`
- `OfficeSupplies.7z`
- `working.zip`
- Recent/CustomDestinations files
- Crypto and NuGet-related paths

The archive-related matches were investigated further. The `OfficeSupplies.7z` process GUID was associated with a PowerShell command that read image pixel data from `monkey.png` and invoked `IEX` on reconstructed content. The `working.zip` activity was followed by `Rar.exe` packaging the archive with a password option. These are suspicious findings requiring further corroboration; the rule itself is broad and has benign-looking matches. See [the APT29 threat-hunting note](../threat-hunting/apt29-day1-powershell-steganography-archive-staging.md).

### PowerShell image-based payload execution

The rule passed syntax validation and returned one match in 196,081 events. The matching Event ID 1 command line used .NET `System.Drawing.Bitmap` and `GetPixel` to read bytes from `monkey.png`, reconstructed content, and invoked `IEX`. This is a high-interest match consistent with image-based payload execution. It is not, by itself, proof of the full payload's intent or impact.

ATT&CK references:
- [T1027.003 — Steganography](https://attack.mitre.org/techniques/T1027/003/)
- [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)

## Reproducible commands

Run from the project root (PowerShell):

```powershell
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/process-access.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/programdata-process-execution.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/powershell-appdata-file-creation.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/powershell-image-payload-execution.yml

& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/process-access.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_access
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/programdata-process-execution.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/powershell-appdata-file-creation.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category file_event
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/powershell-image-payload-execution.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
```

## Interpretation

A match means the telemetry satisfied the rule's selection criteria. It is an investigation lead, not a confirmed incident verdict. Analysts must review the parent/child process chain, account, host, command line, file context, timestamps, and related network or script-block events before assigning a final classification.
