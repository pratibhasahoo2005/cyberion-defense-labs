# Dataset Analysis

## Dataset
- Source: OTRF Security-Datasets (Mordor)
- Scenario: APT29 Windows, Day 1
- Local filename: `apt29_evals_day1_manual_2020-05-01225525.json`
- Format: JSON Lines (one event object per line)

The raw telemetry file is intentionally not stored in this repository. Follow the instructions in [datasets/README.md](../datasets/README.md) to obtain it from the original source.

## Parsing results

The local Python analysis script processed **196,081 events** and reported **0 invalid lines**.

Most frequent event IDs observed:

| Event ID | Events |
|---:|---:|
| 12 | 61,152 |
| 10 | 39,286 |
| 7 | 20,259 |
| 13 | 17,542 |
| 4658 | 10,973 |
| 4656 | 5,497 |
| 4690 | 5,471 |
| 4663 | 5,337 |
| 800 | 5,113 |
| 4103 | 5,080 |
| 5156 | 3,163 |
| 5158 | 1,896 |
| 4703 | 1,802 |
| 11 | 1,653 |
| 3 | 1,230 |
| 4673 | 934 |
| 9 | 652 |
| 4688 | 460 |
| 1 | 450 |

Event types observed:

| Event type | Events |
|---|---:|
| INFO | 154,544 |
| AUDIT_SUCCESS | 40,076 |
| AUDIT_FAILURE | 925 |
| WARNING | 261 |
| VERBOSE | 225 |
| ERROR | 50 |

## Interpretation

- Event ID 10 is prominent in this dataset and represents Sysmon Process Access telemetry; it is the basis for the LSASS access detection rule.
- Event IDs 1 and 11 provide process-creation and file-creation telemetry respectively, and are useful for execution and file activity investigations.
- A detection match is an investigation lead, not proof of malicious activity. Analysts must review process context, account, host, command line, timestamps, and related events before deciding whether activity is malicious.

## Reproducibility

From the project root, run:

```powershell
python scripts/analyze_events.py
```

The dataset must first be placed in the local `datasets/` folder using the filename above.
