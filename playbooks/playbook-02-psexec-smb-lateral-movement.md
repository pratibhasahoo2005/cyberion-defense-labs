# Playbook 02 — PsExec and SMB Lateral Movement

## Purpose
Provide a repeatable response when PsExec, remote service creation, SMB administrative shares, or explicit-credential use suggests possible lateral movement.

## Trigger conditions
- PsExec client execution targeting a remote host.
- Creation or execution of the `PSEXESVC` service.
- Event ID 4648 explicit-credential use targeting an SMB share or administrative host.
- A custom correlation links SMB credential use, PsExec, a remote service, and subsequent process or network activity.

These signals require correlation. Administrative tools can be used legitimately.

## 1. Triage and scope
1. Record source and destination hosts, account, timestamps, process IDs, ProcessGuids, parent ProcessGuids, and sanitized command lines.
2. Identify the PsExec client process and its parent process.
3. On the destination host, inspect service-installation and service-start events, including the service image path and account context.
4. Correlate explicit-credential events with the same target, source host, account, and time window.
5. Review the remote command and child processes. Determine whether unexpected interpreters, scripts, or binaries were launched.
6. Review network connections initiated by the remote process tree and identify destinations, ports, and connection volume.
7. Check whether the activity matches an approved administrator, maintenance window, or deployment tool.

## 2. Decision points
- **Authorized administration:** confirm the operator, change ticket, target, and expected command. Document and close if all evidence is consistent.
- **Unexplained remote execution:** escalate, expand the search to related hosts and accounts, and preserve evidence.
- **Confirmed unauthorized movement:** activate incident response and coordinate containment across source and destination systems.

## 3. Containment
1. Coordinate with the incident commander and system owner before isolating critical servers.
2. Restrict the affected account and remote administrative access using approved identity and network controls.
3. Disable or block unauthorized PsExec use only where operationally approved; do not broadly disable administrative services without impact review.
4. Isolate affected endpoints when active compromise is likely.
5. Preserve service, process, SMB, authentication, and network evidence before removing services or binaries.

## 4. Evidence preservation
- Collect Event IDs 1, 3, 11, 4648, 4697, and relevant service-control records where available.
- Preserve PsExec client and service metadata, file hashes, service configuration, and relevant logs.
- Record source/destination relationships and a normalized timeline.
- Redact passwords and credential arguments from all case notes and public artifacts.
- Keep original evidence in restricted storage with chain-of-custody details.

## 5. Eradication and recovery
1. Remove unauthorized services, binaries, scheduled tasks, or other persistence after evidence is secured.
2. Reset exposed credentials and review privileged group membership and recent authentication.
3. Check other hosts for the same service name, binary hash, account, and process behavior.
4. Restore affected systems from trusted baselines if compromise scope is uncertain.
5. Re-enable required remote administration only through approved, monitored pathways.

## 6. Closure criteria
- Source and destination hosts and accounts are identified.
- Remote execution is classified as authorized or unauthorized with supporting evidence.
- Credential exposure is addressed.
- Related hosts have been checked.
- Evidence, containment decisions, and lessons learned are documented.

## Lab-specific note
The project hunt correlated PsExec client activity, PSEXESVC service execution, explicit SMB credentials, and Python network activity. These relationships support investigation but do not independently prove malicious intent or data exfiltration. Credentials are intentionally omitted from this playbook.
