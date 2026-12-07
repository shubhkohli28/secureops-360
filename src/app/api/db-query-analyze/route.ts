import { invalidInput, isText, readJsonObject } from "@/lib/request-body";
import { authorize } from "@/lib/access";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// Checks a database query and returns risk level with reason.
function analyzeDbQuery(query: string) {
  const normalizedQuery = query.toLowerCase();

  // DROP TABLE can delete an entire table, so it is critical.
  if (normalizedQuery.includes("drop table")) {
    return {
      risk: "Critical",
      reason: "DROP TABLE can delete an entire database table.",
    };
  }

  // DELETE without WHERE can remove all rows from a table.
  if (
    normalizedQuery.includes("delete from") &&
    !normalizedQuery.includes("where")
  ) {
    return {
      risk: "High",
      reason: "DELETE query without WHERE may remove all records.",
    };
  }

  // UPDATE without WHERE can modify every row in a table.
  if (
    normalizedQuery.includes("update") &&
    !normalizedQuery.includes("where")
  ) {
    return {
      risk: "High",
      reason: "UPDATE query without WHERE may modify all records.",
    };
  }

  // SELECT * can expose too much data, especially from sensitive tables.
  if (normalizedQuery.includes("select *")) {
    return {
      risk: "Medium",
      reason: "SELECT * may expose more data than required.",
    };
  }

  // Queries that do not match risky patterns are treated as low risk.
  return {
    risk: "Low",
    reason: "No risky database query pattern detected.",
  };
}

// Receives a query from frontend, analyzes it, stores it, and creates alert if needed.
export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const body = await readJsonObject(request);
  if (!body || !isText(body.query, 8_000) ||
      (body.username !== undefined && !isText(body.username, 128))) {
    return invalidInput("Enter SQL text up to 8,000 characters and an optional username up to 128 characters.");
  }
  const { query } = body;
  const username = typeof body.username === "string" ? body.username : "demo_user";

  // Runs rule-based query risk analysis.
  const analysis = analyzeDbQuery(query);

  // Saves query analysis into PostgreSQL.
  const dbQueryLog = await prisma.dbQueryLog.create({
    data: {
      query,
      username,
      risk: analysis.risk,
      reason: analysis.reason,
    },
  });

  let alert = null;

  // Creates alert for high or critical database query activity.
  if (analysis.risk === "High" || analysis.risk === "Critical") {
    alert = await prisma.alert.create({
      data: {
        type: "Risky Database Query",
        source: "Database Monitor",
        severity: analysis.risk,
        status: "Open",
        ip: "127.0.0.1",
        message: analysis.reason,
      },
    });
  }

  // Sends analysis result and alert back to frontend.
  return NextResponse.json({
    dbQueryLog,
    alert,
  });
}
