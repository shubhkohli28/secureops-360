import { createHash, timingSafeEqual } from "node:crypto";

function digest(value: string) {
  return createHash("sha256").update(value).digest();
}

export function authorize(request: Request): Response | undefined {
  const username = process.env.APP_USERNAME;
  const password = process.env.APP_PASSWORD;
  const configuredOrigin = process.env.APP_ORIGIN;

  if (!username || !password || !configuredOrigin) {
    if (process.env.NODE_ENV === "development" && !username && !password && !configuredOrigin) return;
    return Response.json({ error: "Access is not configured." }, { status: 503 });
  }

  const supplied = request.headers.get("authorization") ?? "";
  const expected = Buffer.from(`${username}:${password}`, "utf8").toString("base64");
  if (!timingSafeEqual(digest(supplied), digest(`Basic ${expected}`))) {
    return Response.json({ error: "Sign-in required." }, {
      status: 401,
      headers: { "WWW-Authenticate": 'Basic realm="SecureOps 360", charset="UTF-8"', "Cache-Control": "no-store" },
    });
  }

  if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
    const origin = request.headers.get("origin");
    const site = request.headers.get("sec-fetch-site");
    if ((origin && origin !== configuredOrigin) || (site && site !== "same-origin" && site !== "none")) {
      return Response.json({ error: "The request must come from the dashboard origin." }, { status: 403 });
    }
  }
}
