import { authorize } from "@/lib/access";

import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// This GET function calculates chart statistics from the last 30 days of alerts.
export async function GET(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  try {
    // Calculate the date exactly 30 days ago.
    const thirtyDaysAgo = new Date();
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);

    // Retrieve only the fields required for calculating statistics.
    const alerts = await prisma.alert.findMany({
      where: {
        createdAt: {
          gte: thirtyDaysAgo,
        },
      },
      select: {
        severity: true,
        source: true,
        createdAt: true,
      },
    });

    // Count how many alerts belong to each severity level.
    const severityCounts = alerts.reduce<Record<string, number>>(
      (counts, alert) => {
        counts[alert.severity] = (counts[alert.severity] || 0) + 1;
        return counts;
      },
      {}
    );

    // Count how many alerts came from each source.
    const sourceCounts = alerts.reduce<Record<string, number>>(
      (counts, alert) => {
        counts[alert.source] = (counts[alert.source] || 0) + 1;
        return counts;
      },
      {}
    );

    // Count alerts for each individual date.
    const dailyCounts = alerts.reduce<Record<string, number>>(
      (counts, alert) => {
        // Convert the complete timestamp into a YYYY-MM-DD date.
        const date = alert.createdAt.toISOString().slice(0, 10);

        counts[date] = (counts[date] || 0) + 1;
        return counts;
      },
      {}
    );

    // Convert the severity object into an array suitable for a chart.
    const alertsBySeverity = Object.entries(severityCounts).map(
      ([severity, count]) => ({
        severity,
        count,
      })
    );

    // Convert the source object into an array suitable for a chart.
    const alertsBySource = Object.entries(sourceCounts).map(
      ([source, count]) => ({
        source,
        count,
      })
    );

    // Convert and sort the daily alert information by date.
    const alertTrend = Object.entries(dailyCounts)
      .map(([date, count]) => ({
        date,
        count,
      }))
      .sort((firstDay, secondDay) =>
        firstDay.date.localeCompare(secondDay.date)
      );

    // Return all calculated statistics to the frontend.
    return NextResponse.json({
      totalAlerts: alerts.length,
      alertsBySeverity,
      alertsBySource,
      alertTrend,
    });
  } catch (error) {
    console.error("Failed to calculate alert statistics:", error);

    return NextResponse.json(
      {
        message: "Failed to calculate alert statistics.",
      },
      {
        status: 500,
      }
    );
  }
}
