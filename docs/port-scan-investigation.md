# Investigating rapid destination port fan-out

## Synthetic fixture

Upload [sample_port_scan.pcap](../sample_port_scan.pcap) and open the **Possible Port Scan** alert. The capture contains 15 synthetic TCP packets from `192.168.1.50` to `10.0.0.5`. The evidence records the first 10 distinct destination ports (20–29) that crossed the rule threshold in roughly 2 milliseconds. The linked host timeline shows the packet timestamps, endpoints, ports, and TCP flags. If the intent is to demonstrate the expected fixture match, mark the finding **True positive** and record that the traffic was synthetic.

## Rule tuning

The original offline rule grouped distinct destination ports by source over the entire capture. The updated rule groups by source, destination, and protocol in a rolling ten-second window. For TCP it considers SYN packets without ACK, and retransmissions to the same port do not increase the distinct-port count.

| Synthetic scenario | Expected port-scan finding | Previous offline rule | Updated rule |
|---|---|---|---|
| Rapid fan-out to one destination, 12 distinct ports | Yes | Match | Match |
| Rapid fan-out to one destination, 11 distinct ports | Yes | Match | Match |
| Distinct ports spread across two destinations | No | Match | No match |
| Maintenance checks spread over time | No | Match | No match |
| Service responses sent to different client ports | No | Match | No match |
| Repeated HTTPS health checks | No | No match | No match |

On this six-scenario suite, the rule matched both labeled positive cases and reduced false alerts from three to zero. These deterministic cases demonstrate the behavior of the rule. They have not been used to estimate production detection or false-positive rates. The rule can miss activity slower than its time window, scans spread across different targets or sources, and scans involving fewer than ten ports.

Reproduce the comparison and fixture check with `PYTHONPATH=sensor python -m unittest discover -s sensor/tests -v`.
