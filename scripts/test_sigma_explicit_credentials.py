import json
from datetime import datetime, timezone
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

RULE = Path("detection-rules/explicit-credentials-smb-access.yml")
DATASET = Path("datasets/apt29_evals_day1_manual_2020-05-01225525.json")


def parse_time(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return datetime(2020, 1, 1, tzinfo=timezone.utc)


def main():
    collection = SigmaCollection.from_yaml(RULE.read_text(encoding="utf-8-sig"))
    matcher = SigmaMatcher(collection)
    total = 0
    matches = 0

    print("Sigma rules loaded:", len(collection.rules))

    with DATASET.open("r", encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, start=1):
            data = json.loads(line)
            if str(data.get("EventID")) != "4648":
                continue

            total += 1
            event = Event(
                timestamp=parse_time(data.get("EventTime")),
                logsource=EventLogSource(product="windows", service="security"),
                data=data,
            )

            for result in matcher.match(event):
                matches += 1
                print(
                    f"MATCH | Line: {line_no} | "
                    f"Account: {data.get('TargetUserName')} | "
                    f"Target: {data.get('TargetInfo')} | "
                    f"IP: {data.get('IpAddress')} | "
                    f"Port: {data.get('IpPort')}"
                )

    print("\n=== FINAL TEST SUMMARY ===")
    print("Event ID 4648 examined:", total)
    print("Actual Sigma matches:", matches)


if __name__ == "__main__":
    main()
