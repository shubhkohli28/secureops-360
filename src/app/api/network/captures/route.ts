import { authorize } from "@/lib/access";
import { callSensor, captureData, networkError } from "@/lib/network";
import { prisma } from "@/lib/prisma";
import type { LiveCapture } from "@/types/network";

export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  try {
    return Response.json({ interfaces: await callSensor<string[]>("/interfaces") });
  } catch (error) {
    return networkError(error);
  }
}

export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const body = await request.json().catch(() => null);
  if (typeof body?.interface !== "string" || body.interface.length < 1 || body.interface.length > 200 ||
      !Number.isInteger(body.duration) || body.duration < 1 || body.duration > 30) {
    return Response.json({ error: "Select an interface and a duration from 1 to 30 seconds." }, { status: 400 });
  }

  try {
    const result = await callSensor<LiveCapture>("/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ interface: body.interface, duration_seconds: body.duration, packet_limit: 500 }),
    }, (body.duration + 10) * 1000);

    const capture = await prisma.networkCapture.create({
      data: {
        ...captureData(result, "live", result.interface),
        startedAt: new Date(result.started_at),
        completedAt: new Date(result.completed_at),
      },
      select: { id: true, packetCount: true, alerts: { select: { id: true } } },
    });
    return Response.json({ capture }, { status: 201 });
  } catch (error) {
    return networkError(error);
  }
}
