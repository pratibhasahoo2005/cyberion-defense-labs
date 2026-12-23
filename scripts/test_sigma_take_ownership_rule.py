import json
from datetime import datetime, timezone
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

RULE = Path("detection-rules/powershell-take-ownership-privilege.yml")
DATASET = Path("datasets/apt29_evals_day1_manual_2020-05-01225525.json")

def parse_time(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return datetime(2020, 1, 1, tzinfo=timezone.utc)

collection = SigmaCollection.from_yaml(RULE.read_text(encoding="utf-8-sig"))
matcher = SigmaMatcher(collection)

total = 0
matches = 0
print("Sigma rules loaded:", len(collection.rules))

with DATASET.open("r", encoding="utf-8-sig") as f:
    for line_no, line in enumerate(f, 1):
        data = json.loads(line)
        if str(data.get("EventID")) != "4674":
            continue
        total += 1
        event = Event(
            timestamp=parse_time(data.get("EventTime")),
            logsource=EventLogSource(product="windows", service="security"),
            data=data
        )
        for result in matcher.match(event):
            matches += 1
            print(f"MATCH | Line: {line_no} | Time: {data.get('EventTime')} | Process: {data.get('ProcessName')} | Privilege: {data.get('PrivilegeList')} | Object: {data.get('ObjectName')}")

print("\n=== FINAL TEST SUMMARY ===")
print("Event ID 4674 examined:", total)
print("Actual Sigma matches:", matches)
