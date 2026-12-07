from datetime import datetime, timezone

from scapy.all import get_if_list, sniff
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet

from app.schemas import CaptureRequest, CaptureResponse, PacketMetadata
from app.services.detection import analyze_network_packets

# This function returns all network interfaces visible to the sensor.
def list_network_interfaces() -> list[str]:
    return get_if_list()


# This function removes packet payloads and keeps only security-relevant metadata.
def convert_packet_to_metadata(packet: Packet) -> PacketMetadata:
    source_ip = "Unknown"
    destination_ip = "Unknown"
    protocol = packet.__class__.__name__
    source_port = None
    destination_port = None
    tcp_flags = None

    # Extract IPv4 addresses when the packet contains an IPv4 layer.
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = f"IP-{packet[IP].proto}"

    # Extract IPv6 addresses when the packet contains an IPv6 layer.
    elif packet.haslayer(IPv6):
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
        protocol = "IPv6"

    # Extract protocol addresses from ARP packets.
    elif packet.haslayer(ARP):
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst
        protocol = "ARP"

    # Extract TCP ports and flags without storing the packet payload.
    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
        tcp_flags = str(packet[TCP].flags)

    # Extract UDP ports without storing the packet payload.
    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)

    # Identify Internet Control Message Protocol packets.
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    # Convert Scapy's packet timestamp into a standard UTC timestamp.
    timestamp = datetime.fromtimestamp(
        float(packet.time),
        tz=timezone.utc,
    ).isoformat()

    return PacketMetadata(
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        tcp_flags=tcp_flags,
        packet_length=len(packet),
    )


# This function performs a limited live capture on an approved interface.
def capture_network_packets(
    request: CaptureRequest,
) -> CaptureResponse:
    available_interfaces = list_network_interfaces()

    # Refuse interface names that are not available to the sensor.
    if request.interface not in available_interfaces:
        raise ValueError("The selected network interface does not exist.")

    started_at = datetime.now(timezone.utc)

    # Scapy stops when either the time limit or packet limit is reached.
    captured_packets = sniff(
        iface=request.interface,
        timeout=request.duration_seconds,
        count=request.packet_limit,
        store=True,
        promisc=False,
    )

    completed_at = datetime.now(timezone.utc)

    # Convert captured packets into safe metadata objects.
    packet_metadata = [
        convert_packet_to_metadata(packet)
        for packet in captured_packets
    ]
    # Analyze the captured metadata for suspicious network behaviour.
    security_findings = analyze_network_packets(packet_metadata)
    return CaptureResponse(
        interface=request.interface,
        started_at=started_at.isoformat(),
        completed_at=completed_at.isoformat(),
        captured_count=len(packet_metadata),
        packets=packet_metadata,
        findings=security_findings,
)
    
