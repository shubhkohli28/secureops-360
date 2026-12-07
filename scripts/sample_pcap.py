from scapy.all import IP, TCP, wrpcap

# Stores all fake packets before writing them into a pcap file.
packets = []

# This is the fake attacker/source IP used in the sample packet capture.
source_ip = "192.168.1.50"

# This is the fake victim/destination IP used in the sample packet capture.
destination_ip = "10.0.0.5"

# Creates packets to many different destination ports to simulate a port scan.
for port in range(20, 35):
    packet = (
        IP(src=source_ip, dst=destination_ip)
        / TCP(sport=12345, dport=port, flags="S")
    )

    packets.append(packet)

# Writes all fake packets into a pcap file that we can upload in the dashboard.
wrpcap("sample_port_scan.pcap", packets)

# Prints a confirmation message after the pcap file is created.
print("Created sample_port_scan.pcap with fake port scan traffic.")