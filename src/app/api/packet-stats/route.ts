import { authorize } from "@/lib/access";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// Handles GET requests for packet scan statistics.
export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  // Counts all packet scans stored in the database.
  const totalPacketScans = await prisma.packetScan.count();

  // Counts packet scans that were marked as suspicious.
  const suspiciousPacketScans = await prisma.packetScan.count({
    where: {
      suspicious: true,
    },
  });

  // Counts packet scans that were marked as safe.
  const safePacketScans = await prisma.packetScan.count({
    where: {
      suspicious: false,
    },
  });

  // Sends packet scan statistics back to the frontend.
  return NextResponse.json({
    totalPacketScans,
    suspiciousPacketScans,
    safePacketScans,
  });
}
