import json
import unittest
from pathlib import Path
from triage import correlate


class TestTriage(unittest.TestCase):
    def setUp(self):
        rows = (Path(__file__).parent / "events.jsonl").read_text().splitlines()
        self.alerts = [{"rule": {"id": str(110101 + i)}, "data": json.loads(row)}
                       for i, row in enumerate(rows[:3])]

    def test_order_and_replay(self):
        cases = correlate(list(reversed(self.alerts)) * 2)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["elapsed_seconds"], 120)

    def test_identity_boundaries(self):
        for field in ("endpoint", "actor", "member_sid", "channel", "lab_source"):
            with self.subTest(field=field):
                item = self.alerts[1]["data"]
                old = item[field]
                item[field] = "different"
                self.assertEqual(correlate(self.alerts), [])
                item[field] = old

    def test_window(self):
        for time, count in (("10:10:00", 1), ("10:10:01", 0), ("10:00:59", 0)):
            self.alerts[2]["data"]["observed_at"] = f"2026-06-01T{time}Z"
            self.assertEqual(len(correlate(self.alerts)), count)

    def test_incomplete(self):
        for i in range(3):
            self.assertEqual(correlate(self.alerts[:i] + self.alerts[i+1:]), [])

    def test_conflict(self):
        with self.assertRaises(ValueError):
            correlate(self.alerts + [dict(self.alerts[0], rule={"id": "110103"})])
