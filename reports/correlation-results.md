# Correlation Detection Results

- Dataset: `apt29_evals_day1_manual_2020-05-01225525.json`
- Total lines read: **196081**
- Invalid JSON lines: **0**

## Event counts
- Event ID 1 (process creation): 450
- Event ID 3 (network connection): 1230
- Event ID 11 (file creation): 1653
- Event ID 4648 (explicit credentials): 15

## Detection results

### Correlation 1 - PowerShell payload and archive staging
- Matches: **1**

### Correlation 2 - PsExec, Python and network activity
- Matches: **1**

### Correlation 3 - SMB explicit credentials and PsExec
- Matches: **4**

## Analyst notes
- These are custom Python correlation analytics, separate from the Sigma rules.
- Correlation matches are investigation leads, not proof of malicious activity.
- Correlation 1 separates same-process file evidence from time-window archive context.
- Correlation 2 summarizes repeated network events for each qualifying Python process.
- Correlation 3 pairs each credential event with the closest unused matching PsExec event.
- Password arguments are redacted from generated command-line evidence.
- No conclusion of data exfiltration should be made without supporting evidence.
