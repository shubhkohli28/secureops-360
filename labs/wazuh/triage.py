"""Correlate the lab's Wazuh alerts using original event time, never replay time."""
from datetime import datetime, timedelta
import json
from pathlib import Path


def correlate(alerts):
    seen, events = {}, []
    for alert in alerts:
        data = alert["data"]
        if data.get("lab_source") != "secureops-windows-v1" or data.get("channel") != "Security":
            continue
        key = data["endpoint"], data["record_id"]
        rule = str(alert["rule"]["id"])
        if key in seen:
            if seen[key] != (rule, data):
                raise ValueError(f"Conflicting records for {key}")
            continue
        seen[key] = (rule, data)
        when = datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError("An explicit UTC offset is required")
        events.append((when, rule, data))
    events.sort(key=lambda event: event[0])
    created, elevated, cases = {}, {}, []
    window = timedelta(minutes=10)
    for when, rule, data in events:
        owner = (data["endpoint"], data["actor"])
        if not all(owner):
            continue
        sid = data.get("member_sid")
        key = (*owner, sid)
        if rule == "110101" and sid:
            created[key] = (when, data)
        elif rule == "110102" and sid and key in created:
            start, creation = created[key]
            if start < when <= start + window:
                elevated[key] = (start, creation, when, data)
        elif rule == "110103":
            for account, (start, creation, added, membership) in list(elevated.items()):
                if account[:2] == owner and added < when <= start + window:
                    cases.append({
                        "endpoint": owner[0], "actor": owner[1], "member_sid": account[2],
                        "evidence": [creation, membership, data],
                        "elapsed_seconds": int((when - start).total_seconds()),
                        "decision": "Escalate for verification",
                    })
                    del elevated[account]
    return cases


if __name__ == "__main__":
    directory = Path(__file__).resolve().parent / "results"
    with (directory / "alerts.jsonl").open() as source:
        cases = correlate(map(json.loads, source))
    (directory / "cases.json").write_text(json.dumps(cases, indent=2) + "\n")
    print(f"{len(cases)} correlated cases")
    if len(cases) != 1 or [row["record_id"] for row in cases[0]["evidence"]] != ["1", "2", "3"]:
        raise SystemExit("Expected one WS-14 case containing events 1, 2 and 3.")
