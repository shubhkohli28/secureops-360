"""Independent synthetic capture scenarios for measuring the port-scan rule."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from unittest import TestCase

from app.schemas import PacketMetadata
from app.services.detection import analyze_network_packets


START = datetime(2026, 1, 12, tzinfo=timezone.utc)


def flow(ports, *, interval=0.35, protocol="TCP", flags="S", source="192.0.2.52",
         destinations=("198.51.100.12",), offset=0):
    return [
        PacketMetadata(
            timestamp=(START + timedelta(seconds=offset + i * interval)).isoformat(),
            source_ip=source,
            destination_ip=destinations[i % len(destinations)],
            destination_port=port,
            protocol=protocol,
            tcp_flags=flags if protocol == "TCP" else None,
            packet_length=72,
        )
        for i, port in enumerate(ports)
    ]


def scenarios():
    return [
        ("TCP fan-out among normal HTTPS traffic", True,
         flow(range(24020, 24034)) + flow([443] * 15, source="192.0.2.53")),
        ("UDP fan-out to one host", True, flow(range(34001, 34013), protocol="UDP")),
        ("Out-of-order packets at the ten-second boundary", True, flow(range(25000, 25011), interval=1)[::-1]),
        ("Retransmitted attempts to distinct ports", True, flow([p for p in range(27010, 27021) for _ in range(2)])),
        ("Slow scan overall", True, flow(range(22004, 22018), interval=2.25)),
        ("Horizontal scan of one port across many hosts", True,
         flow([1111] * 14, destinations=tuple(f"198.51.100.{i}" for i in range(15, 29)))),
        ("Attempts split across sources", True,
         flow(range(29012, 29019)) + flow(range(29019, 29026), source="192.0.2.53")),
        ("Authorized inventory probing", False, flow(range(31011, 31023))),
        ("Distributed platform health checks", False,
         flow(range(44200, 44216), destinations=("198.51.100.21", "198.51.100.22", "198.51.100.23"))),
        ("Clock-spaced deployment steps", False, flow(range(53000, 53014), interval=1.4)),
        ("Application server replying to clients", False, flow(range(55001, 55014), flags="SA")),
        ("Established database connections", False, flow(range(40100, 40115), flags="PA")),
        ("DNS and time synchronization", False, flow([53, 123] * 12, protocol="UDP")),
        ("HTTPS retry burst", False, flow([443] * 20)),
        ("Interleaved traffic from unrelated hosts", False,
         flow(range(37000, 37006)) + flow(range(37006, 37012), source="192.0.2.53")),
        ("Separate maintenance batches", False,
         flow(range(61000, 61006)) + flow(range(61006, 61012), offset=26)),
    ]


def baseline_alert_count(packets):
    ports_by_source = defaultdict(set)
    for packet in packets:
        ports_by_source[packet.source_ip].add(packet.destination_port)
    return int(any(len(ports) >= 10 for ports in ports_by_source.values()))


def tuned_alert_count(packets):
    return sum(finding.detection_type == "Possible Port Scan" for finding in analyze_network_packets(packets))


def evaluate(count_alerts):
    results = [(name, positive, count_alerts(packets)) for name, positive, packets in scenarios()]
    missed = [name for name, positive, alerts in results if positive and not alerts]
    false_alerts = {name: alerts for name, positive, alerts in results if not positive and alerts}
    return len(results), missed, false_alerts


class HoldoutEvaluation(TestCase):
    def test_risk_tradeoff_on_separate_synthetic_captures(self):
        count, baseline_missed, baseline_false = evaluate(baseline_alert_count)
        self.assertEqual(count, 16)
        self.assertEqual(len(baseline_missed), 2)
        self.assertEqual(sum(baseline_false.values()), 6)

        _, tuned_missed, tuned_false = evaluate(tuned_alert_count)
        self.assertEqual(set(tuned_missed), {
            "Slow scan overall",
            "Horizontal scan of one port across many hosts",
            "Attempts split across sources",
        })
        self.assertEqual(tuned_false, {"Authorized inventory probing": 1})


if __name__ == "__main__":
    for name, rule in (("Previous", baseline_alert_count), ("Tuned", tuned_alert_count)):
        count, missed, false_alerts = evaluate(rule)
        total_false = sum(false_alerts.values())
        benign_count = sum(not positive for _, positive, _ in scenarios())
        print(f"{name}: {count} captures, {len(missed)} misses, {total_false} false alerts, "
              f"{total_false / benign_count:.3f} false alerts per benign capture")
        print("  Misses:", ", ".join(missed) or "none")
        print("  False alerts:", ", ".join(false_alerts) or "none")
