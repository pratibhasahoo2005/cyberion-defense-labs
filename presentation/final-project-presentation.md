# APT29 Detection Engineering & Threat Hunting Lab
## Final Project Presentation

---

## Slide 1 — Title

**APT29 Detection Engineering & Threat Hunting Lab**

A hands-on Windows security monitoring project using the OTRF Mordor evaluation dataset.

**Technologies:** Python | Sigma | pySigma | MITRE ATT&CK

---

## Slide 2 — Project Overview

- Analyzed Windows security telemetry from an APT29 evaluation dataset.
- Built and tested 15 Sigma detection rules.
- Conducted two hypothesis-driven threat hunts.
- Developed Python-based event correlation.
- Prepared incident reports, response playbooks, and IOC research notes.

**Project goal:** Demonstrate a practical detection engineering and SOC investigation workflow.

---

## Slide 3 — Dataset and Environment

- Dataset: OTRF Mordor APT29 Windows Day 1 evaluation dataset.
- Format: JSON event records.
- Records analyzed: **196,081**.
- Invalid records reported: **0**.
- Analysis environment: Windows and Python.

The dataset is an evaluation source. A matching event is an investigation lead, not automatic proof of malicious activity.

---

## Slide 4 — Workflow

1. Inspect and validate the event data.
2. Identify useful Windows Event IDs and fields.
3. Develop Sigma detection rules.
4. Validate rules and test them against telemetry.
5. Hunt for suspicious behavior.
6. Correlate process, file, authentication, and network events.
7. Map behaviors to MITRE ATT&CK.
8. Document findings and response guidance.

---

## Slide 5 — Detection Engineering

**15 Sigma rules** were created and validated.

Detection themes include:
- LSASS process access.
- Suspicious PowerShell behavior.
- ProgramData and AppData activity.
- PsExec remote service execution.
- SMB explicit credential use.
- Registry Run key and scheduled-task changes.
- Service installation and archive staging.

Some rules were tested using direct pySigma matching where the CLI path did not load them as expected. Testing details are documented in the validation report.

---

## Slide 6 — Threat Hunt 1: PowerShell and Archive Staging

**Hypothesis:** PowerShell activity may indicate suspicious payload behavior followed by archive staging.

Evidence reviewed:
- PowerShell image and pixel-reading behavior.
- Creation of OfficeSupplies.7z.
- Later archive activity involving working.zip and Rar.exe.
- Process identifiers, parent processes, and timestamps.

**Assessment:** Suspicious behavior requiring investigation. Archive contents and exfiltration were not confirmed.

---

## Slide 7 — Threat Hunt 2: PsExec and Network Activity

**Hypothesis:** Remote execution may be followed by network activity from a related process.

Evidence reviewed:
- PsExec execution targeting NASHUA.
- PSEXESVC remote service activity.
- Explicit credential-use events associated with SMB.
- Python network connections to 192.168.0.4:8443.
- Process ancestry and timestamps.

**Assessment:** Strong correlation for further investigation. Command-and-control and exfiltration were not proven.

---

## Slide 8 — Python Correlation Engine

The correlation engine generated three correlation types:

1. Process and file activity with archive-staging context.
2. Qualifying Python process activity and related network connections.
3. Explicit credential-use events paired with corresponding PsExec activity.

**Output files:**
- reports/correlation-results.json
- reports/correlation-results.md

Sensitive password arguments are redacted. The recorded output scan found zero unredacted password arguments.

---

## Slide 9 — MITRE ATT&CK Coverage

- Coverage matrix: **20 techniques**.
- Tactics represented: **5**.
- Implemented detections are distinguished from review-only coverage.
- Mappings include evidence and limitations.

ATT&CK mapping describes behavioral relevance; it does not establish actor attribution.

---

## Slide 10 — Incident Reports and Playbooks

**Incident case reports:**
1. PowerShell payload behavior and archive staging.
2. PsExec remote execution and related network activity.

**Response playbooks:**
1. Suspicious PowerShell payload.
2. PsExec and SMB remote execution.
3. Suspicious LSASS access.

IOC research notes document observed artifacts and distinguish them from confirmed malicious indicators.

---

## Slide 11 — Tools and Skills Demonstrated

| Tool | Use |
|---|---|
| Python | Event analysis and correlation |
| Sigma / pySigma | Detection rule development and testing |
| Windows event JSON | Security telemetry analysis |
| MITRE ATT&CK | Technique mapping |
| GitHub | Project documentation and version control |

**Skills demonstrated:** Log analysis, detection engineering, threat hunting, event correlation, incident documentation, and security research.

---

## Slide 12 — Limitations and Lessons

- Findings are based on one evaluation dataset, not live enterprise monitoring.
- Detection rules can produce false positives and need tuning.
- Correlation does not automatically prove causation.
- No confirmed data exfiltration, command-and-control, or actor attribution is claimed.
- Production SIEM deployment and live containment were outside this lab's scope.

**Key lesson:** Good security analysis requires evidence, context, validation, and careful conclusions.

---

## Slide 13 — Conclusion

This project demonstrates an end-to-end learning workflow:

**Telemetry → Detection → Hunting → Correlation → ATT&CK Mapping → Incident Response**

It provides practical evidence of foundational SOC and detection engineering skills and a documented portfolio project for entry-level cybersecurity roles.

---

## Slide 14 — Repository

**GitHub:** https://github.com/pratibhasahoo2005/cyberion-defense-labs

The repository contains:
- Sigma rules and validation report.
- Python analysis and correlation scripts.
- Threat-hunt documentation.
- Incident case reports and response playbooks.
- ATT&CK coverage matrix.
- IOC research, methodology, and executive summary.

**Thank you**
