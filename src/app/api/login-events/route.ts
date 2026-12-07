import { authorize } from "@/lib/access";
// This is a Next.js API route that retrieves login event statistics from a database using Prisma. It counts the total number of login events, as well as the number of successful and failed login attempts, and returns this data as a JSON response.
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// The GET function handles the retrieval of login event statistics. It counts the total number of login events, as well as the number of successful and failed login attempts, and returns this data as a JSON response.
export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const totalLoginEvents = await prisma.loginEvent.count();
// Count the number of failed login events in the database using Prisma. This count is used to provide statistics on unsuccessful login attempts.
  const failedLoginEvents = await prisma.loginEvent.count({
    where: {
      success: false,
    },
  });
// The GET function handles the retrieval of login event statistics. It counts the total number of login events, as well as the number of successful and failed login attempts, and returns this data as a JSON response.
  const successfulLoginEvents = await prisma.loginEvent.count({
    where: {
      success: true,
    },
  });

  return NextResponse.json({
    totalLoginEvents,
    failedLoginEvents,
    successfulLoginEvents,
  });
}
