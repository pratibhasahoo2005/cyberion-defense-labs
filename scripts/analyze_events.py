import json
from pathlib import Path
from collections import Counter

dataset_folder = Path("datasets")

json_files = [
    p for p in dataset_folder.rglob("*.json")
    if "apt29_evals_day1_manual" in p.name.lower()
]

if not json_files:
    print("APT29 dataset file not found!")
    raise SystemExit

event_id_counts = Counter()
event_type_counts = Counter()
total_events = 0
invalid_lines = 0

for dataset_file in json_files:
    print("Analyzing:", dataset_file.name)

    with dataset_file.open(
        encoding="utf-8-sig",
        errors="replace"
    ) as file:

        for line in file:
            if not line.strip():
                continue

            try:
                event = json.loads(line)

                if not isinstance(event, dict):
                    invalid_lines += 1
                    continue

                event_id = event.get("EventID", "Unknown")
                event_type = event.get("EventType", "Unknown")

                event_id_counts[str(event_id)] += 1
                event_type_counts[str(event_type)] += 1
                total_events += 1

            except json.JSONDecodeError:
                invalid_lines += 1

print("\n========== APT29 DATASET ANALYSIS ==========")
print("Total events:", total_events)
print("Invalid lines:", invalid_lines)

print("\nMOST COMMON EVENT IDs:")
for event_id, count in event_id_counts.most_common(20):
    print(f"Event ID {event_id}: {count}")

print("\nEVENT TYPES:")
for event_type, count in event_type_counts.most_common():
    print(f"{event_type}: {count}")
