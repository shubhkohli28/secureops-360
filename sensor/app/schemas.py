from pydantic import BaseModel, Field


# This model validates the live-capture settings supplied by the dashboard.
class CaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=200)
    duration_seconds: int = Field(default=10, ge=1, le=60)
    packet_limit: int = Field(default=100, ge=1, le=500)


# This model describes the safe metadata extracted from one network packet.
class PacketMetadata(BaseModel):
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int | None = None
    destination_port: int | None = None
    tcp_flags: str | None = None
    packet_length: int

# This model describes one security finding produced by the detection engine.
class DetectionFinding(BaseModel):
    detection_type: str
    severity: str
    source_ip: str
    description: str
    evidence: dict[str, str | int]

# This model describes the complete result of one capture session.
class CaptureResponse(BaseModel):
    interface: str
    started_at: str
    completed_at: str
    captured_count: int
    packets: list[PacketMetadata]
    findings: list[DetectionFinding]


class PcapAnalysis(BaseModel):
    captured_count: int
    packets: list[PacketMetadata]
    findings: list[DetectionFinding]
    unique_source_ips: int
    unique_destination_ips: int
    top_protocol: str | None
