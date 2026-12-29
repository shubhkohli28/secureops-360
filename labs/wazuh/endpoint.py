"""Summarize Windows Wazuh alert exports without copying command lines or raw logs."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
from uuid import UUID

from triage import correlate

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROCESS_RULES = {"1": "110111", "3": "110113", "11": "110115"}
SECURITY = {"4720": "110101", "4732": "110102", "1102": "110103"}


def security_record(win):
    system = win["system"]
    code = str(system["eventID"])
    if system["channel"] != "Security" or code not in SECURITY:
        return None
    fields = win.get("eventdata") or win.get("logFileCleared") or win.get("userData", {})
    if code == "4732" and fields.get("targetSid") != "S-1-5-32-544":
        return None
    actor = fields.get("subjectUserSid")
    if not actor or actor in ("-", "S-1-0-0"):
        return None
    member = fields.get("targetSid" if code == "4720" else "memberSid")
    if code != "1102" and (not member or member in ("-", "S-1-0-0")):
        return None
    return {"rule": {"id": SECURITY[code]}, "data": {
        "lab_source": "secureops-windows-v1", "channel": "Security",
        "endpoint": system["computer"].casefold(), "actor": actor,
        "record_id": str(system["eventRecordID"]), "observed_at": system["systemTime"],
        "event_code": code, "member_sid": member if code != "1102" else None,
    }}


def investigate(alerts):
    security, processes, seen = [], {}, {}
    for alert in alerts:
        win = alert.get("data", {}).get("win")
        if not win:
            continue
        system = win["system"]
        if system["channel"] == "Security":
            record = security_record(win)
            if record:
                security.append(record)
            continue
        code = str(system["eventID"])
        if (system["channel"] != CHANNEL or code not in PROCESS_RULES or
                str(alert["rule"]["id"]) != PROCESS_RULES[code]):
            continue
        fields = win["eventdata"]
        host = system["computer"].casefold()
        guid = UUID(fields["processGuid"])
        if not host or not guid.int:
            raise ValueError("Missing process identity")
        record_id = str(system["eventRecordID"])
        identity = (host, record_id)
        if identity in seen and seen[identity] != win:
            raise ValueError(f"Conflicting Sysmon record {identity}")
        if identity in seen:
            continue
        seen[identity] = win
        at = datetime.fromisoformat(system["systemTime"].replace("Z", "+00:00"))
        if at.tzinfo is None:
            raise ValueError("Missing event time offset")
        evidence = {"event": code, "record": record_id, "at": at.isoformat(),
                    "image": fields["image"]}
        if code == "3":
            evidence.update(ip=fields["destinationIp"], port=fields["destinationPort"])
        if code == "11":
            evidence["file"] = fields["targetFilename"]
        processes.setdefault((host, str(guid)), []).append((at, evidence))
    cases = []
    for (host, guid), events in sorted(processes.items()):
        events.sort(key=lambda item: item[0])
        starts = [at for at, event in events if event["event"] == "1"]
        if len(starts) != 1:
            continue
        chain = [event for at, event in events if starts[0] <= at <= starts[0] + timedelta(minutes=5)]
        if {event["event"] for event in chain} == set(PROCESS_RULES):
            cases.append({"host": host, "process_guid": guid, "evidence": chain,
                          "decision": "Verify binary ownership, remote service and file purpose"})
    return {"identity": correlate(security), "process": cases}


def verify_replay(alerts, report):
    expected = {"1":"110111", "2":"110113", "3":"110115", "4":"110121",
                "5":"110123", "6":"110125", "7":"110113", "8":"110115"}
    actual = [(row["data"]["win"]["system"]["eventRecordID"], str(row["rule"]["id"]))
              for row in alerts]
    print("Sysmon record and rule pairs", sorted(actual))
    if sorted(actual) != sorted(expected.items()):
        raise ValueError("Unexpected Sysmon matches")
    if [[e["record"] for e in c["evidence"]] for c in report["process"]] != [["1","2","3"]]:
        raise ValueError("Invalid process correlation")
    print("Verified 9 Sysmon scenarios and one process timeline.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("alerts", type=Path)
    parser.add_argument("--verify-replay", action="store_true")
    args = parser.parse_args()
    with args.alerts.open(encoding="utf-8-sig") as stream:
        rows = [json.loads(line) for line in stream if line.strip()]
    result = investigate(rows)
    if args.verify_replay:
        import contextlib
        import sys
        with contextlib.redirect_stdout(sys.stderr):
            verify_replay(rows, result)
    print(json.dumps(result, indent=2))
