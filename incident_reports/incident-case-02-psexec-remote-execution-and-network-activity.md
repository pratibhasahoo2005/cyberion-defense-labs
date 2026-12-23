# Incident Case Report 02 — PsExec Remote Execution and Correlated Network Activity

## 1. Case details

| Field | Value |
|---|---|
| Case ID | CDL-IR-002 |
| Dataset | OTRF Security-Datasets / Mordor — APT29 Windows Day 1 |
| Observed remote target | NASHUA |
| Source IP in network events | 10.0.1.6 |
| Network destination | 192.168.0.4:8443 |
| Account context | SYSTEM in process/service events; DMEVALS\pbeesly shown in network user field |
| Priority | High investigation priority |
| Status | Remote execution and correlated network activity observed; purpose and impact unconfirmed |

## 2. Executive summary

The dataset contains repeated PsExec client launches targeting `\\NASHUA`, followed by creation and execution of the `PSEXESVC.exe` service binary. A related process lineage connects the PsExec service process to Python processes. One Python process generated 348 initiated TCP connection events to `192.168.0.4:8443` from `10.0.1.6`.

This is a strong cross-event investigation lead linking remote service execution to repeated network connections. The available telemetry does not identify the application-layer protocol, prove command-and-control, establish data exfiltration, or confirm the remote host's compromise.

## 3. Scope and data sources

The investigation used the OTRF APT29 Windows Day 1 JSON dataset (196,081 events). Reviewed telemetry included:
- Event ID 1 — process creation.
- Event ID 3 — network connection.
- Event ID 11 — file creation.
- Event ID 4648 — logon using explicit credentials.
- Process image, command line, parent process, process GUID, account and network fields.

No live host, packet capture, proxy logs, or remote-host forensic image was available.

## 4. Key evidence

### Finding A — PsExec client execution

The process telemetry shows repeated execution of:
- Client: `C:\Program Files\SysinternalsSuite\PsExec64.exe`.
- Remote target: `\\NASHUA`.
- Remote command: `C:\Windows\Temp\python.exe`.
- Parent process: PowerShell.
- A credential was supplied as a command-line argument; the value is intentionally redacted.

The Sigma rule `psexec-remote-service-execution.yml` returned 8 matches in the dataset: four PsExec client process launches and four PSEXESVC service process starts. These are consistent with repeated execution cycles, but exact session boundaries should be verified using timestamps, process GUIDs, logon identifiers, and remote-host telemetry.

### Finding B — PSEXESVC service execution

Related events show:
- File creation of `C:\Windows\PSEXESVC.exe` (Event ID 11).
- Process creation of `C:\Windows\PSEXESVC.exe` (Event ID 1).
- Parent image: `C:\Windows\System32\services.exe`.
- Account context: SYSTEM.

This is consistent with PsExec's service-based remote execution mechanism. PsExec is also a legitimate administration utility, so authorization must be checked.

### Finding C — Explicit credentials and SMB

Event ID 4648 analysis identified four matches for explicit credentials used with a CIFS target and port 445. The observed target was `cifs/NASHUA`, and the account field showed `pbeesly`. These records support explicit-credential SMB access activity, not proof that the credential was stolen or misused.

The password value is excluded from this report. If a real or reused credential was exposed in command-line telemetry, rotate it and review authentication activity.

### Finding D — Correlated Python network activity

Sysmon Event ID 3 review identified 348 initiated TCP connection events:
- Process: `C:\Windows\Temp\python.exe`.
- Process GUID: `{5aa8ec29-e5b8-5eac-7903-000000000400}`.
- PID: 2172.
- Source: `10.0.1.6`.
- Destination: `192.168.0.4:8443`.
- User field: `DMEVALS\pbeesly`.
- Event account field: SYSTEM.

The process-creation record showed parent Python PID 2952. That parent Python process was itself created with PSEXESVC.exe (PID 1624) as its parent. The observed lineage is:

```text
PSEXESVC.exe (PID 1624)
  └── python.exe (PID 2952)
        └── python.exe (PID 2172)
              └── 348 initiated TCP connections to 192.168.0.4:8443
```

This is a strong process/network correlation. The destination is a private lab IP. The connection count alone does not establish protocol, malicious intent, command-and-control, or exfiltration.

## 5. Detection results

| Detection | Dataset result | Analyst interpretation |
|---|---:|---|
| PsExec remote service execution | 8 matches | Four client launches and four service process starts |
| Explicit credentials to SMB/CIFS | 4 matches | Explicit-credential access to CIFS/NASHUA on port 445 |
| Python suspicious network connection | 348 matches | Repeated initiated TCP connections from the Python descendant |

Sigma syntax validation for the referenced rules reported no rule or condition errors in the validation output. The Python network and explicit-credential rules were tested with direct pySigma matcher scripts because the CLI reported zero loaded rules for those tests; the helper scripts produced the stated matches.

## 6. MITRE ATT&CK mapping

| Technique | Name | Evidence |
|---|---|---|
| T1021.002 | SMB/Windows Admin Shares | PsExec remote target and CIFS/SMB activity |
| T1569.002 | Service Execution | PSEXESVC service executable created and launched |
| T1059.001 | PowerShell | PowerShell parent process launches PsExec |
| T1071 (investigation lead only) | Application Layer Protocol | Network destination/port observed, but protocol not identified |

T1071 is included only as a follow-up investigation lead; the available telemetry is insufficient to confirm application-layer protocol use.

## 7. Impact assessment

**Confirmed from available telemetry**
- PsExec client execution targeting NASHUA.
- PSEXESVC service file/process activity.
- Four explicit-credential CIFS/SMB matches.
- 348 initiated TCP connections from a Python process descendant to a private IP and port.

**Not established**
- Whether PsExec activity was authorized.
- Whether NASHUA was successfully compromised.
- The purpose or contents of the Python process.
- Whether the network traffic carried command-and-control or data.
- Successful data exfiltration or business impact.

## 8. Recommended response actions

1. Confirm whether PsExec use to NASHUA was approved and identify the source and destination asset owners.
2. Correlate process GUIDs, timestamps, logon IDs, and service installation records across both hosts.
3. Review Windows Security, System, and SMB authentication logs on NASHUA.
4. Inspect `C:\Windows\Temp\python.exe` and its parent executable in a controlled forensic environment; collect hashes and signatures.
5. Identify the owner and role of `192.168.0.4`; inspect firewall, proxy, and packet telemetry for the 8443 connections.
6. Review command-line and authentication logs for credential exposure. Rotate any real credential that was exposed or reused.
7. If confirmed as unauthorized in a live environment, follow the organization's containment and evidence-preservation procedures.

## 9. Lessons and detection improvements

- Correlate PsExec client execution, PSEXESVC service creation, child-process lineage, and network events.
- Add host, logon-session, and time-window context before grouping events into individual remote-execution sessions.
- Treat repeated connections to a private IP as a hunting signal, not automatic proof of C2.
- Monitor explicit-credential use to administrative shares and protect credentials from command-line exposure.
- Document legitimate remote administration as a key false-positive scenario.

## 10. Final analyst conclusion

The dataset supports repeated PsExec remote-execution behaviour and a correlated Python process lineage generating repeated TCP connections. These findings warrant investigation and validation against authorization and destination-host records. They do not, on their own, prove successful compromise, command-and-control, or data exfiltration.

---
Prepared for Cyberion Defense Labs. Credential values are deliberately redacted.
