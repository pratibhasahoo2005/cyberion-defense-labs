# Methodology

## 1. Project Approach

This project follows a repeatable detection engineering and threat hunting workflow using the OTRF Mordor APT29 Windows Day 1 evaluation dataset.

The workflow is:

1. Prepare the project workspace and identify the dataset.
2. Inspect the JSON event structure and check data quality.
3. Summarize event types and Windows Event IDs.
4. Develop Sigma detection rules from observed telemetry and documented hypotheses.
5. Validate rule syntax and test selected rules against the dataset.
6. Investigate notable matches through related process, file, authentication, and network events.
7. Correlate related events with Python.
8. Map observed behaviors to MITRE ATT&CK with confidence and limitations.
9. Document hunts, incident cases, indicators, and response playbooks.
10. Review outputs for accuracy and sensitive-data exposure.

## 2. Dataset

**Source:** OTRF Mordor APT29 Windows Day 1 evaluation dataset.

**File used:** `apt29_evals_day1_manual_2020-05-01225525.json`

The dataset contains Windows event telemetry in JSON format. The analysis processed **196,081 records** and reported **0 invalid records** during the recorded validation run.

The dataset is used as a controlled evaluation source. Its labels and context are not treated as proof that every matching event is malicious.

## 3. Data Preparation and Quality Checks

The JSON event file was read with Python. The analysis checked that records could be parsed and counted key event fields, including Windows Event IDs and event types.

The initial analysis recorded event distributions to help prioritize investigation areas. Important categories included process access, file activity, process creation, network activity, registry activity, and authentication-related events.

Values were interpreted according to the actual event data. Some numeric or Boolean-like fields were represented as strings, so matching logic accounted for the observed representation.

## 4. Detection Engineering

Sigma rules were written as YAML files under `detection-rules/`. Each rule includes relevant metadata, a log source, detection logic, false-positive guidance, and a severity level.

The rule-development process was:

- Identify a behavior or investigation hypothesis.
- Inspect relevant event records and field names.
- Write a Sigma rule for the available telemetry.
- Validate YAML and Sigma structure with Sigma CLI.
- Test matching behavior against the dataset where supported.
- Record match counts, test approach, severity, and limitations.

The project contains **15 rules**. Testing was not identical for every rule: most were checked through the Sigma CLI workflow, while selected rules were tested with direct pySigma matching because the CLI path did not load those rules as expected. The validation report records these distinctions.

A match is treated as a lead for analyst review. Broad conditions, benign administrative activity, and incomplete event context can create false positives.

## 5. Threat Hunting

Two hypothesis-driven hunts were performed.

### Hunt 1: PowerShell, image-based code behavior, and archive staging

The investigation examined PowerShell process and file events for image-reading and pixel-extraction behavior, followed by archive creation and use. Related timestamps, process identifiers, parent processes, and file paths were compared.

The observed sequence supports further investigation of suspicious payload behavior and archive staging. It does not establish the archive contents, successful execution of every staged component, or data exfiltration.

### Hunt 2: PsExec remote execution and network activity

The investigation examined PsExec execution, remote service creation, explicit credential events, and network events from related Python processes. Process identifiers, process ancestry, destination details, and timestamps were used to assess whether the events were related.

The evidence supports a strong investigative lead involving remote execution and subsequent network activity. It does not independently prove command-and-control or data exfiltration.

## 6. Event Correlation

A Python correlation engine was used to connect selected event categories:

1. Process and file activity associated with PowerShell behavior and archive staging.
2. Qualifying Python process activity and its related network connections.
3. Explicit credential-use events and corresponding PsExec activity.

The engine generated two local outputs:
- `reports/correlation-results.json` — structured output used for detailed review and the password-redaction scan.
- `reports/correlation-results.md` — readable summary.

Both output files are committed in the GitHub repository and can be regenerated locally by running the correlation engine.

Correlation logic uses process identifiers, process ancestry, timestamps, event fields, and matching criteria appropriate to each scenario. The correlation report describes the matching logic and its limitations. Correlated records are not automatically proof of causation.

Password-like command-line arguments are redacted. The recorded safety check found **zero unredacted password arguments** in the generated JSON report.

## 7. MITRE ATT&CK Mapping

Observed behaviors and detection hypotheses were mapped to relevant MITRE ATT&CK techniques. The coverage matrix includes **20 techniques across five tactics**.

Mappings are qualified according to the strength of the available evidence. Some entries are implemented detections; others are review-only or investigative leads. A technique mapping does not prove that a specific threat actor performed the activity.

## 8. Incident Documentation and Response

Two incident case reports were prepared from the investigated evidence. Each report documents scope, summary, evidence, timeline, detection results, ATT&CK context, impact assessment, recommendations, and analyst conclusions.

Three response playbooks provide structured investigation and response steps for:
- Suspicious PowerShell payload behavior.
- PsExec and SMB remote-execution activity.
- Suspicious LSASS process access.

IOC research notes list observed artifacts and network details while distinguishing them from confirmed malicious indicators. Credentials and passwords are not included.

## 9. Validation and Quality Review

The project review included:
- Sigma rule syntax and condition validation.
- Dataset parsing and invalid-record checks.
- Comparison of rule matches with source event records.
- Review of threat-hunt evidence and timelines.
- Review of correlation outputs and their stated limitations.
- A scan of the correlation JSON output for unredacted password arguments.
- Verification that project documentation and supporting files were committed to GitHub.

Validation results are recorded in `documentation/detection-validation.md` and the relevant investigation documents.

## 10. Tools

| Tool or framework | Purpose |
|---|---|
| Python | Event analysis, matching support, and correlation |
| Sigma CLI / pySigma | Detection rule validation and testing |
| Windows event JSON | Primary telemetry source |
| MITRE ATT&CK | Behavior and technique mapping |
| GitHub | Project storage, version history, and portfolio sharing |

## 11. Scope and Limitations

- The work is based on one supplied evaluation dataset, not live enterprise monitoring.
- Available telemetry may not contain every event needed to confirm a full attack chain.
- Detection rules may require tuning before production use.
- Some ATT&CK mappings are behavioral interpretations and should be reviewed by an experienced analyst.
- The evidence does not confirm data exfiltration, command-and-control, or real-world actor attribution.
- No production SIEM deployment, endpoint containment, or live incident response was performed as part of this lab.

## 12. Reproducibility

The repository contains the analysis scripts, Sigma rules, documentation, threat-hunt notes, incident reports, playbooks, and the Markdown correlation summary and structured JSON correlation output. Both can be regenerated locally by the script. The large source dataset is not included in the GitHub repository; users must obtain it from its original source and place it in the documented dataset location before rerunning analysis.
