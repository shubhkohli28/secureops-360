import json
from pathlib import Path
import unittest

from endpoint import investigate
from dashboards.build import build

ROOT = Path(__file__).parent


class EndpointTest(unittest.TestCase):
    def setUp(self):
        fixtures = (ROOT / "windows/sysmon.jsonl").read_text().splitlines()
        self.alerts = [{"data": json.loads(line), "rule": {"id": rule}}
                       for line, rule in zip(fixtures[:3], ["110111","110113","110115"])]

    def test_reordered_and_replayed(self):
        reports = investigate(self.alerts[::-1] * 2)["process"]
        self.assertEqual(len(reports), 1)
        self.assertEqual([e["record"] for e in reports[0]["evidence"]], ["1","2","3"])

    def test_host_guid_window(self):
        for field, value in [("computer","WS-99"), ("systemTime","2026-06-01T11:05:02Z"),
                             ("processGuid","9af9f220-1b8a-41d6-beec-0992903257b8")]:
            data = self.alerts[-1]["data"]["win"]["eventdata" if field == "processGuid" else "system"]
            previous, data[field] = data[field], value
            self.assertEqual(investigate(self.alerts)["process"], [])
            data[field] = previous

    def test_conflicting_record(self):
        self.alerts[1]["data"]["win"]["system"]["eventRecordID"] = "1"
        with self.assertRaises(ValueError):
            investigate(self.alerts)

    def test_native_identity_mapping(self):
        rows = []
        for i, code in enumerate(["4720", "4732", "1102"]):
            system = dict(channel="Security", eventID=code, computer="WS-1",
                          eventRecordID=str(i), systemTime=f"2026-06-01T12:0{i}:00Z")
            fields = dict(subjectUserSid="S-1-5-21-1-2-3-1000")
            if i == 0:
                fields["targetSid"] = "S-1-5-21-1-2-3-1001"
            if i == 1:
                fields.update(memberSid="S-1-5-21-1-2-3-1001", targetSid="S-1-5-32-544")
            rows.append({"data":{"win":{"system":system,"eventdata":fields}}})
        self.assertEqual(len(investigate(rows)["identity"]), 1)
        rows[1]["data"]["win"]["eventdata"]["targetSid"] = "S-1-5-32-545"
        self.assertEqual(investigate(rows)["identity"], [])

    def test_saved_objects(self):
        bundle = (ROOT / "dashboards/secureops.ndjson").read_text()
        self.assertEqual(bundle, build())
        entries = list(map(json.loads, bundle.splitlines()))
        identifiers = {(obj["type"], obj["id"]) for obj in entries}
        self.assertEqual(len(identifiers), 16)
        for obj in entries:
            for ref in obj["references"]:
                self.assertIn((ref["type"], ref["id"]), identifiers)
