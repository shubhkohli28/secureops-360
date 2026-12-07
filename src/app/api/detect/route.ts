import { invalidInput, isText, readJsonObject } from "@/lib/request-body";
import { authorize } from "@/lib/access";
import { NextResponse } from "next/server";
import { detectThreats } from "@/lib/detection";
import { prisma } from "@/lib/prisma";

/**
 * Classifies submitted sample text and creates or reuses an alert for detected threats.
 */
export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  // Read the text submitted by the dashboard's Attack Lab.
  const body = await readJsonObject(request);
  if (!body || !isText(body.input, 8_000)) {
    return invalidInput("Enter sample text up to 8,000 characters.");
  }
  const { input } = body;

  // Run the shared threat-detection rules against the submitted text.
  const result = detectThreats(input);

  let alert = null;

  // Clean inputs need no alert; detected threats are linked to an open alert.
  if (result.type !== "Clean") {
  // Reuse the newest matching open alert to avoid repeating the same active finding.
  const existingAlert = await prisma.alert.findFirst({
    where: {
      type: result.type,
      source: "Attack Lab",
      status: "Open",
    },
    orderBy: {
      createdAt: "desc",
    },
  });

  if (existingAlert) {
    alert = existingAlert;
  } else {
    // Store a new alert when there is no matching open alert to reuse.
    alert = await prisma.alert.create({
      data: {
        type: result.type,
        source: "Attack Lab",
        severity: result.severity,
        status: "Open",
        ip: "127.0.0.1",
        message: result.message,
      },
    });
  }
}

  // Return both the classification and the alert (if one was created or reused).
  return NextResponse.json({
    result,
    alert,
  });
}
