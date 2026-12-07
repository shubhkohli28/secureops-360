import type { Analysis } from "@/types/network";

export const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;

class SensorError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

export async function callSensor<T>(path: string, init: RequestInit = {}, timeout = 15_000): Promise<T> {
  const baseUrl = process.env.SENSOR_URL;
  const token = process.env.SENSOR_TOKEN;
  if (!baseUrl || !token) throw new SensorError("The network sensor is not configured.", 503);

  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(new URL(path, baseUrl), {
    ...init,
    headers,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(timeout),
  });

  const data = await response.json();
  if (!response.ok) {
    const knownStatus = [400, 409, 413, 422].includes(response.status);
    throw new SensorError(
      knownStatus && typeof data.detail === "string" ? data.detail : "The sensor could not complete the request.",
      knownStatus ? response.status : 502,
    );
  }

  return data;
}

export function networkError(error: unknown) {
  if (error instanceof SensorError) return Response.json({ error: error.message }, { status: error.status });
  console.error("Network workflow failed", error);
  return Response.json({ error: "Network processing failed. Check sensor and database health." }, { status: 503 });
}

export function captureData(analysis: Analysis, kind: "live" | "pcap", label: string) {
  return {
    kind,
    label,
    packetCount: analysis.captured_count,
    packets: analysis.packets,
    alerts: {
      create: analysis.findings.map((finding) => ({
        type: finding.detection_type,
        source: kind === "live" ? "Network Sensor" : "Packet Analyzer",
        severity: finding.severity,
        ip: finding.source_ip,
        message: finding.description,
        evidence: finding.evidence,
      })),
    },
  };
}
