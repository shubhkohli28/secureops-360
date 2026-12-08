import { authorize } from "@/lib/access";
import { VERCEL_DEMO_MODE } from "@/lib/capture-config";
import { callSensor, captureData, networkError } from "@/lib/network";
import { prisma } from "@/lib/prisma";
import type { LiveCapture } from "@/types/network";

export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const params = new URL(request.url).searchParams;
  // Preserve the original interface-discovery endpoint for existing clients.
  if (params.get("view") !== "history") {
    if (VERCEL_DEMO_MODE) return Response.json({ interfaces: [] });
    try {
      return Response.json({ interfaces: await callSensor<string[]>("/interfaces") });
    } catch (error) {
      return networkError(error);
    }
  }

  const rawBefore = params.get("before");
  const before = rawBefore === null ? undefined : Number(rawBefore);
  if (before !== undefined && (!Number.isInteger(before) || before < 1 || before > 2_147_483_647)) {
    return Response.json({ error: "Invalid capture cursor." }, { status: 400 });
  }

  const pageSize = 20;
  const rows = await prisma.networkCapture.findMany({
    where: before === undefined ? undefined : { id: { lt: before } },
    orderBy: { id: "desc" },
    take: pageSize + 1,
    select: {
      id: true, label: true, kind: true, packetCount: true, createdAt: true,
      _count: { select: { alerts: true } },
    },
  });
  const captures = rows.slice(0, pageSize).map(({ _count, ...capture }) => ({
    ...capture, findingCount: _count.alerts,
  }));
  return Response.json({ captures, nextBefore: rows.length > pageSize ? captures.at(-1)?.id : null });
}

export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  if (VERCEL_DEMO_MODE) {
    return Response.json({ error: "Live capture is disabled in the hosted demo." }, { status: 403 });
  }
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
