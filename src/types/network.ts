export type PacketMetadata = {
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  source_port: number | null;
  destination_port: number | null;
  tcp_flags: string | null;
  packet_length: number;
};

export type Finding = {
  detection_type: string;
  severity: string;
  source_ip: string;
  description: string;
  evidence: Record<string, string | number>;
};

export type Analysis = {
  captured_count: number;
  packets: PacketMetadata[];
  findings: Finding[];
};

export type LiveCapture = Analysis & {
  interface: string;
  started_at: string;
  completed_at: string;
};

export type PcapAnalysis = Analysis & {
  unique_source_ips: number;
  unique_destination_ips: number;
  top_protocol: string | null;
};

export type Investigation = {
  id: number;
  type: string;
  severity: string;
  ip: string;
  status: string;
  message: string | null;
  verdict: string | null;
  notes: string | null;
  evidence: Finding["evidence"] | null;
  capture: {
    kind: string;
    label: string;
    startedAt: string | null;
    completedAt: string | null;
    packetCount: number;
    packets: PacketMetadata[];
  } | null;
};

export type CaptureSummary = {
  id: number;
  label: string;
  kind: string;
  packetCount: number;
  createdAt: string;
  findingCount: number;
};

export type CapturePage = {
  captures: CaptureSummary[];
  nextBefore: number | null;
};

export type CaptureDetail = Omit<CaptureSummary, "findingCount"> & {
  startedAt: string | null;
  completedAt: string | null;
  packets: PacketMetadata[];
  alerts: { id: number; type: string; severity: string; ip: string; status: string }[];
};
