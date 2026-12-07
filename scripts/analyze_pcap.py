import sys
import json
from collections import Counter, defaultdict
from scapy.all import rdpcap, IP, TCP, UDP, ICMP

def analyze_pcap(file_path):
    """Summarize a PCAP capture and flag sources contacting many destination ports."""
    packets = rdpcap(file_path)

    source_ips = set()
    destination_ips = set()
    protocols = Counter()
    ports_by_source = defaultdict(set)

    total_packets = len(packets)

    # Track unique IP endpoints and protocols, grouping destination ports by source IP.
    for packet in packets:
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            source_ips.add(src_ip)
            destination_ips.add(dst_ip)

            if TCP in packet:
                protocols["TCP"] += 1
                ports_by_source[src_ip].add(packet[TCP].dport)

            elif UDP in packet:
                protocols["UDP"] += 1
                ports_by_source[src_ip].add(packet[UDP].dport)

            elif ICMP in packet:
                protocols["ICMP"] += 1

            else:
                protocols["Other"] += 1

    # Report the most frequently observed protocol, or Unknown when none were recognized.
    top_protocol = protocols.most_common(1)[0][0] if protocols else "Unknown"

    suspicious = False
    reason = "No suspicious packet behavior detected."

    # A source contacting at least 10 distinct destination ports may indicate a port scan.
    for src_ip, ports in ports_by_source.items():

        if len(ports) >= 10:
            suspicious = True
            reason = f"Possible port scan detected from {src_ip}. It contacted {len(ports)} different ports."
            break

    result = {
        "totalPackets": total_packets,
        "uniqueSourceIps": len(source_ips),
        "uniqueDestinationIps": len(destination_ips),
        "topProtocol": top_protocol,
        "suspicious": suspicious,
        "reason": reason
    }

    return result

if __name__ == "__main__":
    file_path = sys.argv[1]
    result = analyze_pcap(file_path)
    print(json.dumps(result))