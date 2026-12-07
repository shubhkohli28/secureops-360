import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { mkdir, unlink, writeFile } from "fs/promises";
import path from "path";
import { execFile } from "child_process";
import { promisify } from "util";

// Converts execFile callback style into async/await style.
const execFileAsync = promisify(execFile);

// Forces this API route to run in Node.js because file system and Python execution need Node runtime.
export const runtime = "nodejs";

// Handles uploaded pcap files and sends them to the Python packet analyzer.
export async function POST(request: Request) {
  const formData = await request.formData();

  // Reads the uploaded file from the form data.
  const file = formData.get("file");

  // Validates that a file was actually uploaded.
  if (!(file instanceof File)) {
    return NextResponse.json(
      { error: "No packet file uploaded." },
      { status: 400 }
    );
  }

  // Converts uploaded file data into a Node.js buffer.
  const bytes = await file.arrayBuffer();
  const buffer = Buffer.from(bytes);

  // Creates a temporary upload directory inside the project.
  const uploadDir = path.join(process.cwd(), "tmp", "uploads");
  await mkdir(uploadDir, { recursive: true });

  // Cleans the original file name so it is safer to store temporarily.
  const safeFileName = `${Date.now()}-${file.name.replace(
    /[^a-zA-Z0-9._-]/g,
    "_"
  )}`;

  // Creates the full temporary file path.
  const filePath = path.join(uploadDir, safeFileName);

  // Saves the uploaded pcap file temporarily.
  await writeFile(filePath, buffer);

  try {
    // Points to our Python packet analyzer script.
    const scriptPath = path.join(process.cwd(), "scripts", "analyze_pcap.py");

    // Runs the Python script and passes the uploaded pcap file path to it.
    const { stdout } = await execFileAsync("python", [scriptPath, filePath]);

    // Converts Python JSON output into a JavaScript object.
    const analysis = JSON.parse(stdout);

    // Saves the packet scan result into PostgreSQL.
    const packetScan = await prisma.packetScan.create({
      data: {
        fileName: file.name,
        totalPackets: analysis.totalPackets,
        uniqueSourceIps: analysis.uniqueSourceIps,
        uniqueDestinationIps: analysis.uniqueDestinationIps,
        topProtocol: analysis.topProtocol,
        suspicious: analysis.suspicious,
        reason: analysis.reason,
      },
    });

    let alert = null;

    // Creates a security alert if packet behavior looks suspicious.
    if (analysis.suspicious) {
      alert = await prisma.alert.create({
        data: {
          type: "Suspicious Network Activity",
          source: "Packet Analyzer",
          severity: "High",
          status: "Open",
          ip: "127.0.0.1",
          message: analysis.reason,
        },
      });
    }

    // Sends scan result and alert back to frontend.
    return NextResponse.json({
      packetScan,
      alert,
    });
  } finally {
    // Deletes the temporary uploaded file after analysis is complete.
    await unlink(filePath).catch(() => {});
  }
}