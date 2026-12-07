import { invalidInput, isText, readJsonObject } from "@/lib/request-body";
import { authorize } from "@/lib/access";

// This is a Next.js API route that analyzes uploaded file names for potential security risks. It checks for dangerous file extensions and double extension patterns, and records the analysis results in a database using Prisma. If a high-risk file is detected, an alert is also created in the database.
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
// The analyzeFileName function checks the provided file name for dangerous extensions and double extension patterns. It returns an object containing the risk level and reason for the assessment.
function analyzeFileName(fileName: string) {
  const lowerFileName = fileName.toLowerCase();

  const dangerousExtensions = [
    ".exe",
    ".bat",
    ".cmd",
    ".scr",
    ".vbs",
    ".js",
  ];

  const doubleExtensionPattern =
    /\.[a-z0-9]{2,5}\.(exe|bat|cmd|scr|vbs|js)$/;

  const hasDangerousExtension = dangerousExtensions.some((extension) =>
    lowerFileName.endsWith(extension)
  );

  const hasDoubleExtension = doubleExtensionPattern.test(lowerFileName);

  if (hasDoubleExtension) {
    return {
      risk: "High",
      reason: "File uses a suspicious double-extension pattern.",
    };
  }

  if (hasDangerousExtension) {
    return {
      risk: "High",
      reason: "File has a dangerous executable/script extension.",
    };
  }

  return {
    risk: "Low",
    reason: "No suspicious file extension detected.",
  };
}

// The POST function handles the analysis of uploaded file names. It checks for dangerous file extensions and double extension patterns, records the analysis results in a database using Prisma, and creates an alert if a high-risk file is detected.
export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const body = await readJsonObject(request);
  if (!body || !isText(body.fileName, 255)) {
    return invalidInput("Enter a filename up to 255 characters.");
  }
  const { fileName, fileSize } = body;
  if (fileSize !== undefined && fileSize !== null &&
      (typeof fileSize !== "number" || !Number.isInteger(fileSize) || fileSize < 0 || fileSize > 2_147_483_647)) {
    return invalidInput("File size must be a non-negative whole number within the supported range.");
  }

  const analysis = analyzeFileName(fileName);

  const fileType = fileName.includes(".")
    ? fileName.substring(fileName.lastIndexOf("."))
    : "unknown";

// Record the file scan analysis results in the database using Prisma. This includes the file name, type, size, risk level, and reason for the assessment.
  const fileScan = await prisma.fileScan.create({
    data: {
      fileName,
      fileType,
      fileSize: typeof fileSize === "number" ? fileSize : null,
      risk: analysis.risk,
      reason: analysis.reason,
    },
  });

  let alert = null;

  if (analysis.risk === "High") {
    alert = await prisma.alert.create({
      data: {
        type: "Suspicious File",
        source: "File Analyzer",
        severity: "High",
        status: "Open",
        ip: "127.0.0.1",
        message: `${fileName}: ${analysis.reason}`,
      },
    });
  }

  return NextResponse.json({
    fileScan,
    alert,
  });
}
