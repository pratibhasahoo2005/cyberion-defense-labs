# APT29 Day 1 Threat-Hunting Note: PsExec Remote Service Execution

## Summary

**Dataset:** OTRF Security-Datasets (Mordor), APT29 Windows Day 1  
**Telemetry:** Sysmon-style JSON, primarily process creation (Event ID 1) and file creation (Event ID 11)  
**Observed target:** `NASHUA`  
**Observed account context:** Events ran in the SYSTEM context; the PsExec command specified a domain user.  
**Assessment:** Repeated remote execution and service installation behaviour observed; validate authorization and target-host context before incident classification.

## Evidence

The process telemetry showed repeated executions of:

- `C:\Program Files\SysinternalsSuite\PsExec64.exe`
- Remote target: `\\NASHUA`
- Remote command: `C:\Windows\Temp\python.exe`
- Parent process: PowerShell
- A credential was supplied on the command line. Its value is intentionally redacted and is not reproduced in this report.

The corresponding service activity included:

- File creation of `C:\Windows\PSEXESVC.exe` (Event ID 11; process reported as System).
- Process creation of `C:\Windows\PSEXESVC.exe` (Event ID 1).
- Parent image: `C:\Windows\System32\services.exe`.
- Account context: SYSTEM.

The Sigma rule `psexec-remote-service-execution.yml` returned **8 matches in 196,081 events**: four PsExec client process launches and four PSEXESVC service process starts in the supplied test output. These records are consistent with four repeated PsExec execution cycles, but this count should be confirmed using process GUIDs, timestamps and target-host telemetry before asserting exact session boundaries.

## Correlated network activity

Further review of Sysmon Event ID 3 records identified **348 outbound TCP connection events** from `C:\\Windows\\Temp\\python.exe` to `192.168.0.4:8443`. The connections were initiated from source IP `10.0.1.6`; the user field showed `DMEVALS\\pbeesly`, while the event account field showed SYSTEM.

The process GUID for the 348 network records was `{5aa8ec29-e5b8-5eac-7903-000000000400}` (PID 2172). Its process-creation event showed parent `C:\\Windows\\Temp\\python.exe` (PID 2952). That parent Python process was itself created with `PSEXESVC.exe` as its parent (PID 1624). This creates the following observed lineage:

```text
PSEXESVC.exe (PID 1624)
  └── python.exe (PID 2952)
        └── python.exe (PID 2172)
              └── 348 initiated TCP connections to 192.168.0.4:8443
```

This is a strong cross-event correlation between the PsExec service-execution chain and repeated outbound connections from its Python descendant. It does **not** identify the application-layer protocol or prove command-and-control or exfiltration. The destination is a private lab IP; analysts should validate the destination role, inspect available packet/proxy telemetry, and review the Python program in a controlled environment.

The associated detection is [Python Suspicious Network Connection](../detection-rules/python-suspicious-network-connection.yml), tested using [the pySigma Python matcher script](../scripts/test_sigma_network_rule.py).

## MITRE ATT&CK mapping

| Technique | Name | Why it is relevant |
|---|---|---|
| [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares | PsExec commonly uses Windows administrative shares for remote execution. The command explicitly names a remote host. |
| [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Service Execution | The PSEXESVC service executable is created and launched by the Service Control Manager. |

## Detection validation

- Rule: `detection-rules/psexec-remote-service-execution.yml`
- Sigma syntax check: 0 errors, 0 condition errors, 0 issues.
- Dataset test: 196,081 events processed; 8 matches.
- Severity: Medium (heuristic).
- False positives: Authorized IT administration, endpoint support, software deployment and remote service management.

## Analyst assessment

The combination of a PsExec client launched by PowerShell, a remote target, a temporary command executable, and PSEXESVC launched by the Service Control Manager is a strong lateral-movement investigation lead. PsExec is also a legitimate administration utility. The observed activity should therefore be compared with approved change windows, administrator activity, source and destination host records, and service logs.

The output includes a password as a command-line argument. This report deliberately omits the value. Command-line credential exposure is itself a security concern: where such a credential is real or reused, rotate it and review access logs.

## Recommended follow-up

1. Correlate the PsExec client and PSEXESVC process events using timestamps, process GUIDs, host names and logon identifiers.
2. Review Windows service installation and System logs on the remote host.
3. Review authentication events and SMB activity between the source and `NASHUA`.
4. Inspect the origin and behaviour of `C:\Windows\Temp\python.exe` in a controlled forensic environment.
5. Confirm whether the PsExec activity was authorized and document the business justification.

## Conclusion

The reviewed telemetry supports repeated PsExec remote execution and service-based execution activity. It does not alone establish the purpose of the launched Python process, successful compromise, or the impact on the remote host.
