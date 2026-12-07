import { isIP } from "node:net";
import { invalidInput, isText, readJsonObject } from "@/lib/request-body";
import { authorize } from "@/lib/access";
// This is a Next.js API route that simulates a login attempt and logs the event in a database using Prisma. It checks the provided email and password against hardcoded valid credentials. If the login attempt is unsuccessful, it counts the number of failed attempts from the same IP address within the last 10 minutes. If there are 5 or more failed attempts, it creates an alert for a potential brute force attack.
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
// The POST function handles the login simulation. It receives a request, extracts the email, password, and IP address from the request body, and checks if the credentials are valid. It logs the login event in the database and checks for failed attempts to potentially create an alert for brute force attacks.
export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const body = await readJsonObject(request);
  if (!body || !isText(body.email, 320) || !isText(body.password, 256) ||
      (body.ip !== undefined && (typeof body.ip !== "string" || (body.ip !== "" && !isIP(body.ip))))) {
    return invalidInput("Enter a demo email, a password, and an optional valid IP address.");
  }
  const { email, password } = body;
  const ip = typeof body.ip === "string" && body.ip ? body.ip : "127.0.0.1";

  const isSuccessfulLogin =
    email === "admin@secureops.com" && password === "Admin@123";
// Log the login event in the database using Prisma. The event includes the email, IP address, success status, and reason for the login attempt.
  const loginEvent = await prisma.loginEvent.create({
    data: {
      email,
      ip,
      success: isSuccessfulLogin,
      reason: isSuccessfulLogin ? "Valid credentials" : "Invalid credentials",
    },
  });

  let alert = null;
// If the login attempt is unsuccessful, count the number of failed attempts from the same IP address within the last 10 minutes. If there are 5 or more failed attempts, create an alert for a potential brute force attack.
  if (!isSuccessfulLogin) {
    const failedAttempts = await prisma.loginEvent.count({
      where: {
        ip,
        success: false,
        createdAt: {
          gte: new Date(Date.now() - 10 * 60 * 1000),
        },
      },
    });
// If there are 5 or more failed attempts, check if an alert already exists for this IP address. If it does, use the existing alert; otherwise, create a new alert in the database.
    if (failedAttempts >= 5) {
      const existingAlert = await prisma.alert.findFirst({
        where: {
          type: "Brute Force",
          source: "Authentication",
          ip,
          status: "Open",
        },
      });
// If an existing alert is found, use it; otherwise, create a new alert in the database with the relevant details.
      if (existingAlert) {
        alert = existingAlert;
      } else {
        alert = await prisma.alert.create({
          data: {
            type: "Brute Force",
            source: "Authentication",
            severity: "Critical",
            status: "Open",
            ip,
            message: `Detected ${failedAttempts} failed login attempts from ${ip} within 10 minutes.`,
          },
        });
      }
    }
  }

  return NextResponse.json({
    loginEvent,
    alert,
    success: isSuccessfulLogin,
  });
}
