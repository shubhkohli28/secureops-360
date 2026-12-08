import { authorize } from "@/lib/access";
import { CAPTURE_UPLOAD_LIMIT, MAX_UPLOAD_BYTES } from "@/lib/capture-config";
import { callSensor, captureData, networkError } from "@/lib/network";
import { prisma } from "@/lib/prisma";
import type { PcapAnalysis } from "@/types/network";

export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const contentType = request.headers.get("content-type") ?? "";
  const multipart = contentType.startsWith("multipart/form-data;");
  let fileName = new URL(request.url).searchParams.get("name") ?? "";
  if (!request.body) {
    return Response.json({ error: "Select a .pcap or .pcapng file." }, { status: 400 });
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_UPLOAD_BYTES + (multipart ? 16_384 : 0)) {
        await reader.cancel();
        return Response.json({ error: `Capture files must be ${CAPTURE_UPLOAD_LIMIT} or smaller.` }, { status: 413 });
      }
      chunks.push(value);
    }
  } catch {
    return Response.json({ error: "The capture upload was interrupted." }, { status: 400 });
  } finally {
    reader.releaseLock();
  }

  let payload = new Uint8Array(Buffer.concat(chunks, size));
  if (multipart) {
    const form = await new Response(payload, { headers: { "Content-Type": contentType } }).formData().catch(() => null);
    const file = form?.get("file");
    if (!(file instanceof File)) return Response.json({ error: "Select a capture file." }, { status: 400 });
    fileName = file.name;
    if (file.size > MAX_UPLOAD_BYTES) return Response.json({ error: `Capture files must be ${CAPTURE_UPLOAD_LIMIT} or smaller.` }, { status: 413 });
    payload = new Uint8Array(await file.arrayBuffer());
  }
  if (fileName.length > 255 || !/\.(pcap|pcapng)$/i.test(fileName)) {
    return Response.json({ error: "Select a .pcap or .pcapng file." }, { status: 400 });
  }

  try {
    const result = await callSensor<PcapAnalysis>("/pcap", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: payload,
    }, 30_000);

    const [capture, packetScan] = await prisma.$transaction([
      prisma.networkCapture.create({
        data: captureData(result, "pcap", fileName),
        include: { alerts: true },
      }),
      prisma.packetScan.create({
        data: {
          fileName,
          totalPackets: result.captured_count,
          uniqueSourceIps: result.unique_source_ips,
          uniqueDestinationIps: result.unique_destination_ips,
          topProtocol: result.top_protocol,
          suspicious: result.findings.length > 0,
          reason: result.findings.length ? result.findings.map((finding) => finding.detection_type).join(", ") : "No configured rule matched.",
        },
      }),
    ]);
    return Response.json({ packetScan, captureId: capture.id, alert: capture.alerts[0] ?? null, alerts: capture.alerts });
  } catch (error) {
    return networkError(error);
  }
}
