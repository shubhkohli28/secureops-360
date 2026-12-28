import { authorize } from "@/lib/access";
import { correlate, InvalidLog } from "@/lib/incidents";
import { prisma } from "@/lib/prisma";

const reviews = { orderBy: { id: "desc" as const }, take: 20 };
const limit = 1_000_000;

async function body(request: Request, max: number) {
  const reader = request.body?.getReader();
  if (!reader) throw new InvalidLog("Missing request body.");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "",
    bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > max) {
      await reader.cancel();
      throw new InvalidLog(`The upload exceeds ${max.toLocaleString("en-US")} bytes.`);
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

function invalid(error: unknown) {
  return Response.json(
    { error: error instanceof InvalidLog ? error.message : "Invalid request encoding." },
    { status: 400 },
  );
}

export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const cursor = new URL(request.url).searchParams.get("before");
  if (cursor && !/^[a-f0-9]{64}$/.test(cursor)) return invalid(new InvalidLog("Invalid cursor."));
  const items = await prisma.incident.findMany({
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 7,
    ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
    include: { reviews },
  });
  return Response.json({ cases: items.slice(0, 6), next: items.length > 6 ? items[5].id : null });
}

export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  if (request.headers.get("origin") !== process.env.APP_ORIGIN && process.env.APP_ORIGIN)
    return Response.json({ error: "Dashboard origin required." }, { status: 403 });
  let batch;
  try {
    batch = correlate(await body(request, limit));
    if (batch.cases.some((c) => c.evidence.timeline.length > 500))
      throw new InvalidLog("One incident exceeds 500 observations. Import a shorter time range.");
  } catch (error) {
    return invalid(error);
  }
  const { cases, ...stats } = batch;
  const created = cases.length
    ? await prisma.incident.createMany({ data: cases, skipDuplicates: true })
    : { count: 0 };
  return Response.json({ ...stats, created: created.count, existing: cases.length - created.count });
}

export async function PATCH(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  if (request.headers.get("origin") !== process.env.APP_ORIGIN && process.env.APP_ORIGIN)
    return Response.json({ error: "Dashboard origin required." }, { status: 403 });
  let input;
  try {
    input = JSON.parse(await body(request, 16000));
  } catch (error) {
    return invalid(error);
  }
  const { id, version, owner, verdict, notes } = input ?? {};
  if (
    typeof id !== "string" ||
    !/^[a-f0-9]{64}$/.test(id) ||
    !Number.isSafeInteger(version) ||
    version < 0 ||
    version > 2147483646 ||
    typeof owner !== "string" ||
    !owner.trim() ||
    owner.length > 64 ||
    typeof notes !== "string" ||
    !notes.trim() ||
    notes.length > 2000 ||
    /\p{Cs}/u.test(owner + notes) ||
    (owner + notes).includes("\0") ||
    !["Investigating", "Escalated", "True positive", "False positive", "Inconclusive"].includes(verdict)
  )
    return invalid(new InvalidLog("Provide an owner, a valid verdict and investigation notes."));
  const updated = await prisma.$transaction(async (tx) => {
    const changed = await tx.incident.updateMany({
      where: { id, version },
      data: { version: { increment: 1 } },
    });
    if (!changed.count) return null;
    await tx.incidentReview.create({
      data: {
        incidentId: id,
        owner: owner.trim(),
        verdict,
        notes: notes.trim(),
        analyst: process.env.APP_USERNAME ?? "local",
      },
    });
    return tx.incident.findUniqueOrThrow({ where: { id }, include: { reviews } });
  });
  return updated
    ? Response.json(updated)
    : Response.json({ error: "Case changed or unavailable. Reload before saving." }, { status: 409 });
}
