from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from socket import inet_ntop, AF_INET, AF_INET6
import struct

import dpkt

from app.schemas import PacketMetadata, PcapAnalysis
from app.services.detection import analyze_network_packets

MAX_PACKETS = 5_000
MAX_UPLOAD_BYTES = 8 * 1024 * 1024


class PcapLimitError(ValueError):
    pass


def metadata(timestamp, frame: bytes, link_type: int) -> PacketMetadata:
    if link_type == dpkt.pcap.DLT_EN10MB:
        network = dpkt.ethernet.Ethernet(frame).data
    elif link_type == dpkt.pcap.DLT_LINUX_SLL:
        network = dpkt.sll.SLL(frame).data
    elif link_type in {dpkt.pcap.DLT_RAW, 101, 228, 229}:
        network = dpkt.ip.IP(frame) if frame[0] >> 4 == 4 else dpkt.ip6.IP6(frame)
    else:
        raise ValueError("This capture uses an unsupported link type. Export Ethernet, Linux cooked v1, or raw IP.")

    source = destination = "Unknown"
    protocol = "Other"
    source_port = destination_port = flags = None

    if isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
        ipv4 = isinstance(network, dpkt.ip.IP)
        address_family = AF_INET if ipv4 else AF_INET6
        source = inet_ntop(address_family, network.src)
        destination = inet_ntop(address_family, network.dst)
        protocol = "IPv4" if ipv4 else "IPv6"
        transport = network.data

        if isinstance(transport, (dpkt.tcp.TCP, dpkt.udp.UDP)):
            tcp = isinstance(transport, dpkt.tcp.TCP)
            protocol = "TCP" if tcp else "UDP"
            source_port, destination_port = transport.sport, transport.dport
            if tcp:
                flags = "".join(letter for letter, bit in zip("FSRPAUEC", range(8)) if transport.flags & (1 << bit))
        elif isinstance(transport, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
            protocol = "ICMP" if ipv4 else "ICMPv6"
    elif isinstance(network, dpkt.arp.ARP):
        protocol = "ARP"
        if len(network.spa) == len(network.tpa) == 4:
            source = inet_ntop(AF_INET, network.spa)
            destination = inet_ntop(AF_INET, network.tpa)

    return PacketMetadata(
        timestamp=datetime.fromtimestamp(float(timestamp), timezone.utc).isoformat(),
        source_ip=source,
        destination_ip=destination,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        tcp_flags=flags,
        packet_length=len(frame),
    )


def analyze_pcap(content: bytes) -> PcapAnalysis:
    packets = []
    try:
        source = BytesIO(content)
        reader = dpkt.pcapng.Reader(source) if content.startswith(b"\x0a\x0d\x0d\x0a") else dpkt.pcap.Reader(source)
        link_type = reader.datalink()
        for timestamp, frame in reader:
            if len(packets) >= MAX_PACKETS:
                raise PcapLimitError(f"Captures may contain at most {MAX_PACKETS:,} packet records.")
            packets.append(metadata(timestamp, frame, link_type))
    except (dpkt.UnpackError, OSError, EOFError, IndexError, OverflowError, struct.error) as error:
        raise ValueError("The file is not a readable PCAP or PCAPNG capture.") from error

    if not packets:
        raise ValueError("The capture contains no readable packet records.")

    protocols = Counter(packet.protocol for packet in packets)
    return PcapAnalysis(
        captured_count=len(packets),
        packets=packets,
        findings=analyze_network_packets(packets),
        unique_source_ips=len({packet.source_ip for packet in packets if packet.source_ip != "Unknown"}),
        unique_destination_ips=len({packet.destination_ip for packet in packets if packet.destination_ip != "Unknown"}),
        top_protocol=protocols.most_common(1)[0][0],
    )
