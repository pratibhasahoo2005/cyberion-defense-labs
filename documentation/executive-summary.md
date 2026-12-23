# Executive Summary

## Project
**APT29 Detection Engineering & Threat Hunting Lab**

This project is a hands-on security operations lab built with the OTRF Mordor APT29 Windows Day 1 evaluation dataset. It demonstrates how a junior security analyst can examine Windows telemetry, write and validate Sigma detections, investigate suspicious activity, map findings to MITRE ATT&CK, and document incident response actions.

## Objectives
- Analyze Windows event telemetry using Python.
- Build and validate a collection of Sigma detection rules.
- Identify suspicious PowerShell, process-access, archive-staging, credential-use, remote-execution, and network-activity patterns.
- Perform hypothesis-driven threat hunts and document evidence.
- Create correlation logic to connect related events.
- Produce incident reports, response playbooks, and an ATT&CK coverage matrix.

## Dataset and Analysis
The lab analyzed **196,081 Windows event records** from the selected dataset. The processing check reported **0 invalid records**. Analysis focused on process creation, process access, file activity, network connections, authentication, and other Windows security events.

The dataset is an evaluation dataset. Findings in it are treated as investigation leads and are not automatically assumed to represent a live compromise.

## Detection Engineering
The project contains **15 Sigma detection rules**. The rules were checked for syntax and condition issues, and relevant rules were tested against the dataset. Detection themes include:
- Suspicious PowerShell execution and payload-related behavior.
- LSASS process access.
- PsExec and remote service execution.
- Explicit credential use with SMB access.
- Run-key and scheduled-task changes.
- Service installation and suspicious archive creation.

Some rules use direct pySigma matching where the available Sigma CLI processing path did not load the rule as expected. Their testing method and limitations are documented. A rule match is an alert for investigation, not proof of malicious intent.

## Threat Hunting and Correlation
Two hypothesis-driven hunts were completed:
1. PowerShell activity involving image-based code execution and archive staging.
2. PsExec remote execution followed by Python network activity.

A Python correlation engine generated three types of correlation results and exported JSON and Markdown reports. The results help connect related process, file, authentication, and network events. Correlation does not by itself prove causation, command-and-control, or data exfiltration.

## Investigation Outcomes
Two incident case reports document the evidence, timelines, detection results, ATT&CK context, impact assessment, and recommended response actions:
- PowerShell payload behavior and archive staging.
- PsExec remote execution and related network activity.

Three incident response playbooks cover suspicious PowerShell payload activity, PsExec/SMB lateral-movement investigation, and suspicious LSASS access. IOC research notes record observed indicators and clearly distinguish observed values from confirmed malicious indicators.

## MITRE ATT&CK
The project includes an ATT&CK coverage matrix spanning **20 techniques across five tactics**. The matrix distinguishes implemented detections from review-only coverage and records important mapping limitations.

## Tools and Technologies
- Python
- Windows event log JSON telemetry
- Sigma and pySigma
- MITRE ATT&CK
- GitHub for project version control and documentation

## Key Limitations
- The analysis is limited to the supplied evaluation dataset and its available telemetry.
- Some detections are broad heuristics and may produce false positives.
- ATT&CK mappings indicate behavioral relevance, not confirmed adversary attribution.
- No verified file hashes were available for all observed artifacts.
- The available evidence does not establish successful data exfiltration or confirmed command-and-control.
- Credentials and password arguments are intentionally excluded or redacted from project outputs.

## Conclusion
This lab demonstrates an end-to-end beginner-level detection engineering and threat hunting workflow: inspect telemetry, develop detections, validate rules, correlate events, investigate leads, map behavior to ATT&CK, and document response guidance. It is a portfolio learning project and does not claim production SOC deployment or confirmed attribution to a real-world threat actor.
