import { authorize } from "@/lib/access";
import { prisma } from "@/lib/prisma";

type Context = { params: Promise<{ id: string }> };

const statuses = ["Open", "Investigating", "Resolved"];
const verdicts = ["True positive", "False positive", "Inconclusive"];

async function alertId(context: Context) {
  const id = Number((await context.params).id);
  return Number.isSafeInteger(id) && id > 0 && id <= 2_147_483_647 ? id : null;
}

export async function GET(request: Request, context: Context) {
  const denied = authorize(request);
  if (denied) return denied;
  const id = await alertId(context);
  const alert = id === null ? null : await prisma.alert.findUnique({ where: { id }, include: { capture: true } });
  if (!alert) return Response.json({ error: "Alert not found." }, { status: 404 });
  return Response.json(alert, { headers: { "Cache-Control": "no-store" } });
}

export async function PATCH(request: Request, context: Context) {
  const denied = authorize(request);
  if (denied) return denied;
  const id = await alertId(context);
  const body = await request.json().catch(() => null);
  if (!body || !statuses.includes(body.status) ||
      (body.verdict !== undefined && body.verdict !== null && !verdicts.includes(body.verdict)) ||
      (body.notes !== undefined && (typeof body.notes !== "string" || body.notes.length > 2000))) {
    return Response.json({ error: "Provide a valid status, verdict, and notes up to 2,000 characters." }, { status: 400 });
  }

  if (id === null) return Response.json({ error: "Alert not found." }, { status: 404 });
  const result = await prisma.alert.updateManyAndReturn({
    where: { id },
    data: { status: body.status, verdict: body.verdict, notes: body.notes },
  });
  if (!result.length) return Response.json({ error: "Alert not found." }, { status: 404 });
  return Response.json(result[0]);
}
