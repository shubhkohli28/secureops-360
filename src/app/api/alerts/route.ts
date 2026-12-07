import { authorize } from "@/lib/access";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// Handles GET request to fetch recent alerts from PostgreSQL.
export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  // Calculates the date/time exactly 30 days before now.
  const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);

  // Fetches only alerts created within the last 30 days.
  const alerts = await prisma.alert.findMany({
    where: {
      createdAt: {
        gte: thirtyDaysAgo,
      },
    },
    orderBy: {
      createdAt: "desc",
    },
  });

  // Sends recent alerts back to the frontend.
  return NextResponse.json(alerts);
}
