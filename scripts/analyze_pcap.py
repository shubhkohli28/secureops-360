"""Analyze a capture locally using the same rules as the dashboard."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor"))

from app.services.pcap import MAX_UPLOAD_BYTES, analyze_pcap


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()

    try:
        with args.capture.open("rb") as capture:
            content = capture.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            parser.error("Capture files must be 8 MiB or smaller.")
        result = analyze_pcap(content)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print(json.dumps({
        "totalPackets": result.captured_count,
        "uniqueSourceIps": result.unique_source_ips,
        "uniqueDestinationIps": result.unique_destination_ips,
        "topProtocol": result.top_protocol,
        "suspicious": bool(result.findings),
        "reason": ", ".join(finding.detection_type for finding in result.findings) or "No configured rule matched.",
    }))


if __name__ == "__main__":
    main()
