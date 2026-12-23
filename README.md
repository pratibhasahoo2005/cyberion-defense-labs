# Cyberion Defense Labs
## Detection Engineering & Threat Hunting Lab

**Project status:** Core project content completed; final documentation and portfolio review  
**Focus:** Windows detection engineering, threat hunting, and incident response  
**Dataset:** OTRF Security-Datasets — APT29 Windows Day 1 telemetry

Cyberion Defense Labs is a cybersecurity portfolio project built around the analysis of Windows security events. It demonstrates how an analyst can inspect telemetry, create and test Sigma detections, correlate related events with Python, map observed behaviours to MITRE ATT&CK, and document investigation findings.

The project uses Python, Sigma, MITRE ATT&CK, and Splunk as a supporting analysis platform. The emphasis is on evidence-based investigation: a detection match is an alert or lead for review, not automatic proof of compromise.

## Project highlights

- **15 Sigma detection rules** covering process access, PowerShell, archive activity, remote execution, network activity, registry changes, services, scheduled tasks, and credential use.
- **3 correlation-style detections** implemented in a Python correlation engine.
- **2 hypothesis-driven threat hunts** with documented evidence and limitations.
- **2 incident case reports** with timelines, assessment, and recommended response actions.
- **3 incident-response playbooks** for suspicious PowerShell activity, PsExec/SMB lateral movement, and suspicious LSASS access.
- **MITRE ATT&CK coverage matrix** with 20 techniques across 5 tactics, distinguishing implemented detections from review-only mappings.
- **IOC research notes**, detection validation results, executive summary, and methodology documentation.

## Dataset and handling

The analysis uses the OTRF Security-Datasets APT29 Windows Day 1 JSON-lines dataset:

`apt29_evals_day1_manual_2020-05-01225525.json`

The dataset contains **196,081 events** in the analysed copy, with **0 invalid records** reported by the analysis script. The raw dataset is approximately 367 MB and is intentionally excluded from this repository. See [datasets/README.md](datasets/README.md) for source and local setup information.

## Repository guide

| Folder | Contents |
|---|---|
| `datasets/` | Dataset source and local setup notes; raw data is excluded |
| `detection-rules/` | 15 Sigma detection rules |
| `scripts/` | Python event analysis, rule-testing helpers, and correlation engine |
| `reports/` | Published correlation-results summary in Markdown; JSON is generated locally by the correlation engine |
| `threat-hunting/` | Two hypothesis-driven hunt reports |
| `incident_reports/` | Two incident case reports |
| `playbooks/` | Three incident-response playbooks |
| `mitre_mapping/` | MITRE ATT&CK coverage matrix |
| `documentation/` | Validation, IOC research, executive summary, and methodology |
| `presentation/` | Final project presentation |

## Key documentation

- [Executive summary](documentation/executive-summary.md)
- [Methodology](documentation/methodology.md)
- [Detection validation report](documentation/detection-validation.md)
- [IOC research notes](documentation/ioc-research-notes.md)
- [MITRE ATT&CK coverage matrix](mitre_mapping/attack-coverage-matrix.md)
- [Threat hunt 1 — PowerShell payload and archive staging](threat-hunting/apt29-day1-powershell-steganography-archive-staging.md)
- [Threat hunt 2 — PsExec remote execution and network activity](threat-hunting/apt29-day1-psexec-remote-service-execution.md)
- [Correlation results](reports/correlation-results.md)
- [Final presentation](presentation/final-project-presentation.md)

### Incident case reports and response playbooks

**Incident reports**
- [Case 1 — PowerShell payload and archive staging](incident_reports/incident-case-01-powershell-payload-and-archive-staging.md)
- [Case 2 — PsExec remote execution and network activity](incident_reports/incident-case-02-psexec-remote-execution-and-network-activity.md)

**Response playbooks**
- [Playbook 1 — Suspicious PowerShell payload](playbooks/playbook-01-suspicious-powershell-payload.md)
- [Playbook 2 — PsExec and SMB lateral movement](playbooks/playbook-02-psexec-smb-lateral-movement.md)
- [Playbook 3 — Suspicious LSASS access](playbooks/playbook-03-suspicious-lsass-access.md)

## Tools and technologies

- Python 3
- Sigma and sigma-cli
- MITRE ATT&CK
- Windows security telemetry / Sysmon-style event data
- Splunk (supporting analysis)
- GitHub

## Reproduce the basic event summary

1. Install Python 3.
2. Obtain the dataset from its original source and place the JSON-lines file in the local `datasets/` directory. Do not commit the raw dataset.
3. Open PowerShell at the repository root and run:

```powershell
python scripts/analyze_events.py
```

The script reports the number of valid and invalid records, common Event IDs, and event types. Run `python scripts/correlation_engine.py` to generate the local JSON and Markdown correlation outputs. The Markdown summary is included in this repository; the JSON output can be regenerated locally.

## Validate Sigma rules

Install `sigma-cli` and run a check against an individual rule, for example:

```powershell
sigma check detection-rules/process-access.yml
```

The validation report documents the checks performed across the rule set. Some dataset matching was performed with direct pySigma-based helper scripts where the installed CLI/backend did not load the rule as expected; those cases are identified in the project documentation. Do not interpret a zero CLI match as proof that the behaviour was absent.

## Investigation and evidence limitations

- The dataset is a controlled evaluation dataset, not live enterprise monitoring.
- Rule matches and correlation results are investigation leads and require analyst validation.
- Some observed activity may be benign or part of the evaluation scenario.
- The available evidence does not prove data exfiltration, command-and-control, or attribution to a real-world actor.
- Credentials and password arguments are intentionally redacted from documentation and outputs.
- The raw dataset is not included in this repository.

## Project purpose

This repository demonstrates practical entry-level SOC and detection-engineering workflow: telemetry review, detection logic, event correlation, ATT&CK mapping, threat hunting, incident documentation, and response planning.
