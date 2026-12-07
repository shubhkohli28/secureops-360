import { authorize } from "@/lib/access";
import { prisma } from "@/lib/prisma";

export async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const denied = authorize(request);
  if (denied) return denied;
  const id = Number((await params).id);
  if (!Number.isInteger(id) || id < 1 || id > 2_147_483_647) {
    return Response.json({ error: "Invalid capture ID." }, { status: 400 });
  }

  const capture = await prisma.networkCapture.findUnique({
    where: { id },
    select: {
      id: true, kind: true, label: true, createdAt: true,
      startedAt: true, completedAt: true, packetCount: true, packets: true,
      alerts: {
        orderBy: { id: "asc" },
        select: { id: true, type: true, severity: true, ip: true, status: true },
      },
    },
  });
  if (!capture) return Response.json({ error: "Capture not found." }, { status: 404 });
  return Response.json({ capture });
}
