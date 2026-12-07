from collections import Counter, defaultdict

from app.schemas import DetectionFinding, PacketMetadata


# These ports commonly expose services that deserve additional monitoring.
SUSPICIOUS_SERVICE_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "Remote Desktop",
    5900: "VNC",
}


# These thresholds control when network behaviour becomes suspicious.
PORT_SCAN_THRESHOLD = 10
SYN_FLOOD_THRESHOLD = 20
TRAFFIC_SPIKE_THRESHOLD = 100


# This function examines captured packet metadata and produces security findings.
def analyze_network_packets(
    packets: list[PacketMetadata],
) -> list[DetectionFinding]:
    findings: list[DetectionFinding] = []

    # Store the unique destination ports contacted by each source address.
    ports_by_source: dict[str, set[int]] = defaultdict(set)

    # Count TCP SYN packets sent by each source address.
    syn_packets_by_source: Counter[str] = Counter()

    # Count the total number of packets sent by each source address.
    packets_by_source: Counter[str] = Counter()

    # Store suspicious service ports contacted by each source address.
    suspicious_ports_by_source: dict[str, set[int]] = defaultdict(set)

    # Process every captured packet once and collect behavioural statistics.
    for packet in packets:
        source_ip = packet.source_ip

        # Ignore packets where a useful source address could not be extracted.
        if source_ip == "Unknown":
            continue

        packets_by_source[source_ip] += 1

        # TCP packets can contribute to port-scan and SYN-flood detections.
        if packet.protocol == "TCP":
            if packet.destination_port is not None:
                ports_by_source[source_ip].add(
                    packet.destination_port
                )

                # Record access to services that require extra monitoring.
                if packet.destination_port in SUSPICIOUS_SERVICE_PORTS:
                    suspicious_ports_by_source[source_ip].add(
                        packet.destination_port
                    )

            tcp_flags = packet.tcp_flags or ""

            # A SYN packet without ACK usually begins a new TCP connection.
            if "S" in tcp_flags and "A" not in tcp_flags:
                syn_packets_by_source[source_ip] += 1

    # Detect a source contacting many different destination ports.
    for source_ip, destination_ports in ports_by_source.items():
        if len(destination_ports) >= PORT_SCAN_THRESHOLD:
            sorted_ports = sorted(destination_ports)

            findings.append(
                DetectionFinding(
                    detection_type="Possible Port Scan",
                    severity="High",
                    source_ip=source_ip,
                    description=(
                        "One source contacted many different "
                        "destination ports during the capture."
                    ),
                    evidence={
                        "unique_destination_ports": len(sorted_ports),
                        "ports": ",".join(
                            str(port) for port in sorted_ports
                        ),
                    },
                )
            )

    # Detect a large number of TCP connection attempts from one source.
    for source_ip, syn_count in syn_packets_by_source.items():
        if syn_count >= SYN_FLOOD_THRESHOLD:
            severity = "Critical" if syn_count >= 50 else "High"

            findings.append(
                DetectionFinding(
                    detection_type="Possible SYN Flood",
                    severity=severity,
                    source_ip=source_ip,
                    description=(
                        "A source generated an unusually high number "
                        "of TCP SYN packets."
                    ),
                    evidence={
                        "syn_packet_count": syn_count,
                    },
                )
            )

    # Detect access to exposed or high-risk network services.
    for source_ip, suspicious_ports in suspicious_ports_by_source.items():
        sorted_ports = sorted(suspicious_ports)

        service_names = [
            SUSPICIOUS_SERVICE_PORTS[port]
            for port in sorted_ports
        ]

        findings.append(
            DetectionFinding(
                detection_type="Suspicious Service Access",
                severity="Medium",
                source_ip=source_ip,
                description=(
                    "The source contacted one or more sensitive "
                    "network services."
                ),
                evidence={
                    "ports": ",".join(
                        str(port) for port in sorted_ports
                    ),
                    "services": ",".join(service_names),
                },
            )
        )

    # Detect a source producing a large amount of traffic in one capture.
    for source_ip, packet_count in packets_by_source.items():
        if packet_count >= TRAFFIC_SPIKE_THRESHOLD:
            findings.append(
                DetectionFinding(
                    detection_type="Traffic Spike",
                    severity="Medium",
                    source_ip=source_ip,
                    description=(
                        "A source generated an unusually high number "
                        "of packets during the capture."
                    ),
                    evidence={
                        "packet_count": packet_count,
                    },
                )
            )

    return findings