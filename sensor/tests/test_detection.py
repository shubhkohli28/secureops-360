from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import TestCase

from app.schemas import PacketMetadata
from app.services.detection import analyze_network_packets
from app.services.pcap import analyze_pcap


def packets(ports, *, destinations=("198.51.100.10",), spacing=0.2, flags="S"):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [
        PacketMetadata(
            timestamp=(start + timedelta(seconds=index * spacing)).isoformat(),
            source_ip="192.0.2.10",
            destination_ip=destinations[index % len(destinations)],
            destination_port=port,
            protocol="TCP",
            tcp_flags=flags,
            packet_length=60,
        )
        for index, port in enumerate(ports)
    ]


def has_port_scan(traffic):
    return any(finding.detection_type == "Possible Port Scan" for finding in analyze_network_packets(traffic))


class DetectionTests(TestCase):
    def test_labeled_port_scan_scenarios(self):
        scenarios = [
            ("fast sequence to one host", packets(range(20000, 20012)), True, True),
            ("second fast sequence", packets(range(31000, 31011), spacing=0.5), True, True),
            ("requests spread across two hosts", packets(range(20000, 20014), destinations=("198.51.100.10", "198.51.100.11")), False, True),
            ("maintenance spread over time", packets(range(20000, 20012), spacing=2), False, True),
            ("responses from a service to client ports", packets(range(20000, 20012), flags="SA"), False, True),
            ("repeated HTTPS health check", packets([443] * 8), False, False),
        ]
        for label, traffic, expected, previous in scenarios:
            with self.subTest(label=label):
                legacy_match = len({p.destination_port for p in traffic}) >= 10
                self.assertEqual(legacy_match, previous)
                self.assertEqual(has_port_scan(traffic), expected)

    def test_retransmissions_do_not_count_as_distinct_ports(self):
        self.assertFalse(has_port_scan(packets([20000] * 25)))

    def test_disordered_metadata_still_uses_event_time(self):
        self.assertTrue(has_port_scan(list(reversed(packets(range(20000, 20012))))))

    def test_other_sensor_findings(self):
        self.assertEqual(
            {finding.detection_type for finding in analyze_network_packets(packets([445] * 100))},
            {"Possible SYN Flood", "Suspicious Service Access", "Traffic Spike"},
        )

    def test_repository_capture_has_real_evidence_fields(self):
        path = Path(__file__).resolve().parents[2] / "sample_port_scan.pcap"
        result = analyze_pcap(path.read_bytes())
        self.assertEqual(result.captured_count, 15)
        finding = next(item for item in result.findings if item.detection_type == "Possible Port Scan")
        self.assertEqual(finding.source_ip, "192.168.1.50")
        self.assertEqual(finding.evidence["destination_ip"], "10.0.0.5")
        self.assertEqual(finding.evidence["unique_destination_ports"], 10)

    def test_malformed_capture_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_pcap(b"not a PCAP")
