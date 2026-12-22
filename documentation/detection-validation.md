# Detection Rule Validation

## Validation approach

Sigma rules are syntax-checked with Sigma CLI and selected rules are matched against the OTRF APT29 Windows Day 1 JSONL telemetry. The raw dataset is excluded from this repository; see [dataset instructions](../datasets/README.md).

## Current results

| Rule | Syntax check | Dataset match test | Result |
|---|---|---|---|
| [Suspicious LSASS Process Access](../detection-rules/process-access.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 326 matches across 196,081 events |
| [Suspicious Executable Launched From ProgramData](../detection-rules/programdata-process-execution.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Completed | 1 match across 196,081 events |
| [PowerShell File Creation in AppData Roaming](../detection-rules/powershell-appdata-file-creation.yml) | Passed: 0 errors, 0 condition errors, 0 issues | Pending | Dataset match test still needs to be recorded |

## Analyst notes

### LSASS process access

The rule matched Sysmon Event ID 10 records where `TargetImage` ends with `lsass.exe`. The 326 matches should be triaged using the source process image, account, host, access details, and surrounding events. Legitimate security and endpoint monitoring software can access LSASS, so a match alone is not proof of credential dumping.

### ProgramData process execution

The rule matched one Sysmon Event ID 1 record with an image path under `C:\ProgramData\`. The observed path was:

`C:\ProgramData\victim\â€®cod.3aka3.scr`

This unusual executable path warrants investigation, but the rule is a heuristic. The path alone does not establish user execution or malicious intent. The ATT&CK mapping and detection logic should be reviewed against surrounding process and user context before the rule is promoted.

### PowerShell file creation in AppData Roaming

The rule passed Sigma syntax validation. Its dataset match result has not yet been recorded, so it is not counted as a dataset-tested detection at this stage.

## Reproducible commands

Run from the project root (PowerShell):

```powershell
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/process-access.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/programdata-process-execution.yml
& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" check detection-rules/powershell-appdata-file-creation.yml

& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/process-access.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_access

& "$env:APPDATA\Python\Python313\Scripts\sigma.exe" match detection-rules/programdata-process-execution.yml --events datasets/apt29_evals_day1_manual_2020-05-01225525.json --format jsonl --product windows --category process_creation
```

The PowerShell/AppData rule still needs a match test with a compatible file-event pipeline and a recorded result.
