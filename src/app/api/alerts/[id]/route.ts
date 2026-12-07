import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

/**
 * Changes an alert's status and returns the updated database record.
 */
export async function PATCH(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  // Resolve the dynamic route segment and read the requested status from the body.
  const { id } = await params;
  const body = await request.json();

  // Persist the status change for the alert identified by its numeric ID.
  const updatedAlert = await prisma.alert.update({
    where: {
      id: Number(id),
    },
    data: {
      status: body.status,
    },
  });

  // Return the updated alert so the dashboard can refresh its local copy.
  return NextResponse.json(updatedAlert);
}