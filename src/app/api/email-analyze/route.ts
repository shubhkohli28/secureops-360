import { invalidInput, isText, readJsonObject } from "@/lib/request-body";
import { authorize } from "@/lib/access";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

// The analyzeEmail function evaluates the sender, subject, and body of an email to determine its phishing risk. It assigns a score based on the presence of urgent language, suspicious links, and mentions of trusted brands from unverified senders. The function returns an object containing the phishing score, risk level, and reasons for the assessment.
function analyzeEmail(sender: string, subject: string, body: string) {
  const text = `${sender} ${subject} ${body}`.toLowerCase();

  let score = 0;
  const reasons: string[] = [];

  const urgentWords = [
    "urgent",
    "immediately",
    "verify your account",
    "account suspended",
    "password expires",
    "limited time",
  ];

  const suspiciousLinkPatterns = [
    "bit.ly",
    "tinyurl",
    "free-login",
    "verify-login",
    "secure-update",
  ];

  const fakeBrandWords = [
    "paypal",
    "bank",
    "microsoft",
    "google",
    "instagram",
  ];

  // Evaluate the email content for phishing indicators and adjust the score and reasons accordingly.
  if (urgentWords.some((word) => text.includes(word))) {
    score += 35;
    reasons.push("Uses urgent or threatening language.");
  }

  if (suspiciousLinkPatterns.some((word) => text.includes(word))) {
    score += 35;
    reasons.push("Contains suspicious shortened or fake login links.");
  }

  if (fakeBrandWords.some((word) => text.includes(word)) && !sender.includes("@google.com")) {
    score += 20;
    reasons.push("Mentions trusted brand names from an unverified sender.");
  }

  if (sender.includes("support") && !sender.includes(".com")) {
    score += 10;
    reasons.push("Sender address looks unusual.");
  }

  // Map the accumulated indicator score to the risk bands shown by the dashboard.
  let risk = "Low";

  if (score >= 70) {
    risk = "High";
  } else if (score >= 35) {
    risk = "Medium";
  }

  return {
    phishingScore: Math.min(score, 100),
    risk,
    reason: reasons.length > 0 ? reasons.join(" ") : "No phishing indicators detected.",
  };
}

// This is the post function which brings information and stores in database and check for alerts
  export async function POST(request: Request) {
  const denied = authorize(request);
  if (denied) return denied;
  const body = await readJsonObject(request);
  if (!body || !isText(body.sender, 320) || !isText(body.subject, 998) || !isText(body.body, 20_000)) {
    return invalidInput("Provide a sender, subject, and email body within the supported length limits.");
  }
  const { sender, subject, body: emailBody } = body;

  const analysis = analyzeEmail(sender, subject, emailBody);

  const emailScan = await prisma.emailScan.create({
    data: {
      sender,
      subject,
      body: emailBody,
      phishingScore: analysis.phishingScore,
      risk: analysis.risk,
      reason: analysis.reason,
    },
  });

  let alert = null;

  // Persist an alert only for high-risk results; lower-risk scans remain in scan history.
  if (analysis.risk === "High") {
    alert = await prisma.alert.create({
      data: {
        type: "Phishing Email",
        source: "Email Analyzer",
        severity: "High",
        status: "Open",
        ip: "127.0.0.1",
        message: `${subject}: ${analysis.reason}`,
      },
    });
  }

  return NextResponse.json({
    emailScan,
    alert,
  });
}
