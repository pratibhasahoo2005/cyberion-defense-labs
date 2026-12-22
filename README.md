# Cyberion Defense Labs
## Detection Engineering & Threat Hunting Engagement

**Status:** In progress  
**Track:** Detection Engineering  
**Primary dataset:** OTRF Mordor — APT29 Windows Day 1 telemetry

Cyberion Defense Labs is a portfolio project focused on analysing Windows security telemetry, engineering Sigma detections, mapping observed behaviour to MITRE ATT&CK, and documenting threat-hunting and incident-response investigations.

The project uses Python for dataset inspection and analysis, Sigma for portable detection rules, MITRE ATT&CK for technique mapping, and Splunk as a supporting analysis tool.

## Objectives

- Analyse publicly documented Windows event telemetry.
- Build and validate Sigma detection rules against the selected dataset.
- Record detection rationale, severity, and expected false positives.
- Map detections and hunt findings to MITRE ATT&CK.
- Develop hypothesis-driven threat hunts and incident case reports.
- Document incident-response playbooks and IOC research.

## Dataset

The local analysis uses the OTRF Security-Datasets APT29 Windows Day 1 JSON-lines dataset:

`apt29_evals_day1_manual_2020-05-01225525.json`

The raw dataset is intentionally **not stored in this repository** because it is approximately 367 MB. See [datasets/README.md](datasets/README.md) for source and local setup details.

## Tools

- Python 3
- Sigma / sigma-cli
- MITRE ATT&CK
- Splunk (supporting analysis)
- Git and GitHub

## Repository layout

```text
cyberion-defense-labs/
├── datasets/          # Dataset source and local setup notes (raw data excluded)
├── detection-rules/   # Sigma detection rules
├── documentation/     # Methodology and project documentation
├── incident-reports/  # Incident case reports
├── ioc-research/      # Indicator research notes
├── mitre-mapping/     # ATT&CK coverage mapping
├── playbooks/         # Incident response playbooks
├── presentation/      # Final project presentation
├── scripts/           # Python analysis utilities
└── threat-hunting/    # Hunt hypotheses, queries, and findings
```

## Run the dataset summary script

1. Install Python 3.
2. Place the dataset in the local `datasets/` directory (do not commit the raw file).
3. From the repository root, run:

```powershell
python scripts/analyze_events.py
```

The script reads JSON-lines records and reports total valid events, invalid lines, common Event IDs, and event types.

## Validate Sigma rules

Install `sigma-cli` separately, then run from the repository root:

```powershell
sigma check detection-rules/process-access.yml
sigma check detection-rules/programdata-process-execution.yml
sigma check detection-rules/powershell-appdata-file-creation.yml
```

To match a rule against the local JSON-lines dataset, use the matching Sigma backend and log-source options for the installed Sigma CLI version. Detection matches are investigation leads, **not proof of malicious activity**; each hit needs contextual review.

## Current progress

- [x] Selected OTRF APT29 Windows Day 1 telemetry.
- [x] Built a Python event-summary script.
- [x] Added three initial Sigma rules.
- [x] Validated the process-access and ProgramData process-creation rules with sigma-cli.
- [ ] Test and tune every rule against the dataset.
- [ ] Expand the rule library to 15+ detections, including 3+ correlation-style detections.
- [ ] Complete the MITRE ATT&CK coverage matrix (20+ techniques across 4+ tactics).
- [ ] Complete 2+ hypothesis-driven threat hunts.
- [ ] Complete 2+ incident case reports.
- [ ] Write 3+ incident-response playbooks.
- [ ] Add IOC research, executive summary, methodology, and final presentation.

## Responsible interpretation

This is a controlled learning and portfolio project using public research telemetry. A rule match alone does not establish compromise. Findings must be corroborated with surrounding events, process context, account activity, and other available evidence.
