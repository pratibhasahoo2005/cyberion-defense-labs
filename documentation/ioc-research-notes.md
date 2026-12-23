# IOC Research Notes — APT29 Day 1 Lab Dataset

## Purpose and handling

This document records observable indicators and investigation pivots from the OTRF Mordor APT29 Windows Day 1 dataset used in this project. These are **lab-observed indicators**, not independently confirmed public threat-intelligence IOCs. The dataset label does not by itself prove actor attribution.

Do not block or hunt globally on these values without validating them in the environment where they are observed. The IP addresses below are private RFC 1918 addresses and are meaningful only in the lab or a network using the same addressing.

## Indicator register

| Indicator | Type | Observed context | Confidence / interpretation | Recommended handling |
|---|---|---|---|---|
| `192.168.0.4` | Private IPv4 address | Destination of repeated TCP connections on port `8443` from a Python process in the correlated remote-execution process tree | Medium-confidence investigation lead. The destination is observed; malicious C2 is not proven. | Review destination ownership, service, packet/proxy logs, and connection purpose in the lab. Do not treat as a public IOC or block globally. |
| `10.0.1.6` | Private IPv4 address | Source address associated with SMB explicit-credential activity to NASHUA on port `445`; also associated with the Python network activity context | Medium-confidence source-host pivot. | Identify the source asset and account; correlate authentication and endpoint telemetry. |
| `NASHUA` | Hostname | SMB target and remote PsExec execution target; PSEXESVC activity observed in the remote execution chain | High-confidence infrastructure pivot within this dataset; not inherently malicious. | Review host owner, service installation, logons, and process activity. |
| `SCRANTON.dmevals.local` | Hostname | Source-side host for observed PowerShell, explicit-credential, and PsExec client activity | High-confidence source-host pivot within this dataset. | Review process ancestry, user context, authentication events, and approved admin activity. |
| `C:\\Users\\pbeesly\\Downloads\\monkey.png` | File path | PowerShell image-processing behavior reads the image and extracts bytes using pixel data before dynamic execution | High-interest file pivot. No hash or recovered payload is established in the documented evidence. | Preserve the file if available; calculate SHA-256; inspect metadata and content using safe forensic tooling. |
| `C:\\Windows\\Temp\\Rar.exe` | File path / process image | Archive creation activity using a password-protection option was observed in the staging sequence | Medium-confidence investigation lead. The path/name alone does not establish a malicious binary. | Collect file hash, signature, compile metadata, parent process, and archive metadata. Never publish archive passwords. |
| `PSEXESVC.exe` | Process / service name | Remote service execution associated with PsExec activity on NASHUA | High-confidence lateral-movement investigation pivot; PsExec can be legitimate administration. | Validate service creation, binary path/hash, service account, initiating account, and change approval. |
| `python.exe` | Process image | Python execution in the remote process tree followed by network connections to `192.168.0.4:8443` | Medium-confidence behavioral indicator; Python is a legitimate interpreter. | Validate executable path, hash, signer, script arguments, parent process, and destination purpose. |
| `Rar.exe` | Process image | Used to create a password-protected archive during the observed staging sequence | Medium-confidence behavioral indicator. | Correlate with archive file creation, parent process, user, and approved software inventory. |
| `OfficeSupplies.7z` | Archive filename | Created by the suspicious PowerShell image-decoding process context | High-interest filename/path pivot in this dataset; archive contents and transfer are not confirmed. | Preserve archive, calculate hash, inspect contents in an isolated analysis environment, and correlate subsequent access. |
| `working.zip` | Archive filename | Created in a later staging sequence and processed by Rar.exe | High-interest filename pivot; content and exfiltration are not confirmed. | Preserve and hash if available; inspect creation/access timeline and destination. |
| `Draft.Zip` | Archive filename | File creation observed during an earlier PowerShell-related sequence | Low-to-medium confidence contextual pivot; surrounding context is incomplete. | Correlate creator process, file metadata, content, and nearby events before drawing conclusions. |
| `192.168.0.4:8443` | Network endpoint | Repeated initiated TCP connections attributed to the Python process in the threat-hunt evidence | Medium-confidence network investigation lead. No protocol content or exfiltration proof is documented. | Review flow records, DNS/proxy/firewall context, service ownership, and volume/direction. |

## Process and event pivots

- **PowerShell image-decoding behavior:** process command line references `System.Drawing.Bitmap`, `GetPixel`, byte reconstruction, and dynamic execution. Treat the behavior as high-interest; the project has not independently recovered or validated the decoded payload.
- **PsExec remote execution:** PsExec client activity targets `\\NASHUA`; a remote `PSEXESVC` service and Python execution are present in the documented process chain.
- **SMB explicit credentials:** Event ID 4648 records explicit-credential use targeting `cifs/NASHUA` over port `445`. Credential values are intentionally excluded from this document and all public artifacts.
- **Python network activity:** repeated initiated TCP connections to `192.168.0.4:8443` were correlated with the remote Python process. The network destination and volume are investigation pivots, not proof of command-and-control or exfiltration.
- **LSASS access:** the LSASS access rule generated 326 matches. This is a broad telemetry finding requiring source-process and access-right triage, not 326 confirmed credential-dumping incidents.

## Hashes and enrichment status

No verified SHA-256 hashes are included in the evidence summarized for this document. Do not invent hashes or use filenames as hash substitutes.

Before promoting any item to a confirmed IOC:
1. Acquire the original file or binary from the lab evidence source.
2. Calculate SHA-256 with a trusted local tool.
3. Record the exact file path, host, timestamp, acquisition source, and file size.
4. Check digital signature and metadata.
5. Enrich using approved internal or reputable threat-intelligence sources.
6. Record source, lookup date, confidence, and any conflicting benign reputation.
7. Reassess whether the indicator is environment-specific, shared infrastructure, or a generic tool.

## False-positive and operational cautions

- Private IP addresses can be reused by unrelated organizations and labs.
- PsExec, Python, PowerShell, RAR utilities, and Windows services can all be used for legitimate administration or development.
- File names such as `working.zip` and `Draft.Zip` are not unique identifiers.
- A suspicious command line or correlation does not independently establish successful compromise.
- Do not publish credentials, password arguments, tokens, or sensitive archive contents.
- Do not claim data theft, C2, or APT29 attribution without additional corroborating evidence.

## Analyst conclusion

The strongest investigation pivots in this dataset are the PowerShell image-decoding and dynamic-execution behavior, the PsExec/PSEXESVC remote execution chain, SMB explicit-credential use targeting NASHUA, and Python network activity to a private destination on port 8443. These observations support a coherent investigation narrative, but the available evidence documented here does not prove data exfiltration or independently establish actor attribution.
