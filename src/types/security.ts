// Represents one security alert shown in the dashboard table.
export type Alert = {
  id: number;
  type: string;
  source: string;
  severity: string;
  status: string;
  ip: string;
  message?: string | null;
  time?: string;
  createdAt?: string;
};

// Represents login statistics shown on dashboard cards.
export type LoginStats = {
  totalLoginEvents: number;
  failedLoginEvents: number;
  successfulLoginEvents: number;
};

// Represents packet analyzer statistics shown on dashboard cards.
export type PacketStats = {
  totalPacketScans: number;
  suspiciousPacketScans: number;
  safePacketScans: number;
};