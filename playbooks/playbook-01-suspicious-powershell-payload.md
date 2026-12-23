# Playbook 01 — Suspicious PowerShell Payload Execution

## Purpose
Guide a SOC analyst through triage and response when PowerShell runs with suspicious flags, decodes content from an image or other file, invokes dynamically generated code, or creates unusual files.

## Trigger conditions
- Hidden PowerShell window or execution-policy bypass combined with unusual command-line activity.
- PowerShell uses image-processing APIs such as `System.Drawing.Bitmap` and pixel-reading methods, then passes decoded content to `IEX` or another execution mechanism.
- PowerShell creates unexpected scripts, DLLs, archives, or temporary files.
- A relevant Sigma rule or correlation analytic fires.

A single PowerShell event is not sufficient to declare an incident.

## 1. Triage and scope
1. Record alert ID, host, logged-on account, event timestamp, process ID, ProcessGuid, parent ProcessGuid, image path, and sanitized command line.
2. Retrieve the process-creation event and surrounding process, file, network, and authentication events.
3. Establish the parent-child chain. Identify the initiating user and whether the activity is associated with an approved administrative task.
4. Check file creation around the process start time. Record full paths, hashes, signer information, and timestamps where available.
5. Look for follow-on execution, persistence changes, archive creation, and outbound connections.
6. Compare the behavior with approved scripts, software deployment, and change records.

## 2. Decision points
- **Likely benign:** documented owner, approved change, expected script and destination, and no suspicious follow-on activity. Record the rationale and close as benign.
- **Suspicious, not confirmed:** unexplained obfuscation, image-based decoding, hidden execution, or unusual child processes. Escalate for deeper analysis.
- **Confirmed compromise:** validated malicious payload or unauthorized execution with supporting evidence. Activate incident response and containment.

## 3. Containment
1. Follow the organization's incident authority and obtain approval before isolating a production endpoint.
2. If active compromise is likely, isolate the host using the approved EDR/network containment workflow while preserving the management channel if required.
3. Disable or restrict the affected account only after checking business impact and identity dependencies.
4. Block confirmed malicious hashes, domains, or IPs through approved controls. Do not block an address solely because it appears in this lab dataset.
5. Preserve volatile and endpoint evidence before shutdown or cleanup when feasible.

## 4. Evidence preservation
- Export relevant process, PowerShell, file, network, and authentication logs.
- Preserve suspicious scripts and files in a controlled evidence store.
- Record SHA-256 hashes, collection time, collector, source host, and chain of custody.
- Keep original command lines sanitized in reports; never publish passwords, tokens, or secrets.
- Do not execute recovered payloads on a production system.

## 5. Eradication and recovery
1. Remove malicious artifacts only after evidence collection and approval.
2. Remove unauthorized persistence and investigate related hosts for the same indicators.
3. Rebuild or restore the endpoint from a trusted source if integrity cannot be established.
4. Rotate credentials or secrets that may have been exposed, using the organization's identity-response process.
5. Restore network access gradually and monitor for recurrence.

## 6. Closure criteria
- Scope and affected accounts/hosts are documented.
- Evidence is preserved and indicators are validated.
- Unauthorized execution and persistence are removed.
- Required credential resets and recovery checks are complete.
- Detection gaps, false positives, and lessons learned are recorded.

## Lab-specific note
The APT29 Day 1 hunt documented PowerShell image-pixel decoding followed by dynamic execution, along with archive-staging activity. This is a high-interest investigation lead. The project does not claim that archive contents or data exfiltration were proven.
