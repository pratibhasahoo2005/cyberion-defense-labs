import json
from datetime import datetime, timezone
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher


RULE_PATH = Path("detection-rules/python-suspicious-network-connection.yml")
DATASET_PATH = Path("datasets/apt29_evals_day1_manual_2020-05-01225525.json")


def parse_timestamp(value):
    """Parse dataset timestamps; use UTC fallback only when unavailable."""
    if value:
        try:
            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            return timestamp
        except ValueError:
            pass
    return datetime(2020, 1, 1, tzinfo=timezone.utc)


def main():
    if not RULE_PATH.is_file():
        raise FileNotFoundError(f"Sigma rule not found: {RULE_PATH}")
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    print("Loading Sigma rule...")
    collection = SigmaCollection.from_yaml(
        RULE_PATH.read_text(encoding="utf-8-sig")
    )
    print("Rules loaded:", len(collection.rules))

    matcher = SigmaMatcher(collection)
    network_events = 0
    match_count = 0

    print("\nTesting network events...")
    with DATASET_PATH.open("r", encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, start=1):
            try:
                event_data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {exc}"
                ) from exc

            if str(event_data.get("EventID")) != "3":
                continue

            network_events += 1
            event = Event(
                timestamp=parse_timestamp(
                    event_data.get("UtcTime") or event_data.get("EventTime")
                ),
                logsource=EventLogSource(
                    product="windows",
                    category="network_connection",
                ),
                data=event_data,
            )

            for result in matcher.match(event):
                match_count += 1
                print(
                    f"MATCH | Event #{line_number} | "
                    f"Rule: {result.rule.title} | "
                    f"Destination: {event_data.get('DestinationIp')}:"
                    f"{event_data.get('DestinationPort')} | "
                    f"Process: {event_data.get('Image')} | "
                    f"ProcessGuid: {event_data.get('ProcessGuid')}"
                )

    print("\n=== FINAL TEST SUMMARY ===")
    print("Sigma rules loaded:", len(collection.rules))
    print("Network events examined:", network_events)
    print("Actual rule matches:", match_count)


if __name__ == "__main__":
    main()
