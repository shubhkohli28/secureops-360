"""Check actual manager output against the expected rule, level and event identity."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXPECTED = {
    "1": ("110101", 6), "2": ("110102", 10), "3": ("110103", 12),
    "4": ("110101", 6), "5": ("110100", 3), "6": ("110102", 10),
    "7": ("110103", 12), "8": ("110100", 3), "9": ("110100", 3),
    "10": ("110100", 3), "end-of-batch": ("110100", 3),
}


def verify(alerts):
    events = {event["record_id"]: event for event in
              map(json.loads, (ROOT / "events.jsonl").read_text().splitlines())}
    seen = {}
    for alert in alerts:
        data = alert["data"]
        key = data["record_id"]
        rule = alert["rule"]
        if key in seen or key not in EXPECTED:
            raise ValueError(f"Unexpected or duplicate event {key}")
        if any(data.get(k) != v for k, v in events[key].items()):
            raise ValueError(f"Field mismatch for {key}")
        seen[key] = (str(rule["id"]), rule["level"])
        print(key, data["endpoint"], *seen[key])
    if seen != EXPECTED:
        raise ValueError(f"Missing or incorrect results: {EXPECTED.items() - seen.items()}")
    print("Matched all 12 scenarios and the end marker.")


if __name__ == "__main__":
    with (ROOT / "results/alerts.jsonl").open() as stream:
        verify(map(json.loads, stream))
