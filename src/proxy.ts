import { NextResponse, type NextRequest } from "next/server";
import { authorize } from "@/lib/access";

export function proxy(request: NextRequest) {
  if (request.nextUrl.pathname === "/demo" && ["GET", "HEAD"].includes(request.method)) {
    return NextResponse.next();
  }
  const denied = authorize(request);
  if (denied) return denied;

  const response = NextResponse.next();
  response.headers.set("Cache-Control", "no-store");
  return response;
}

export const config = {
  matcher: ["/((?!api/healthz$|_next/static/|favicon.ico$).*)"],
};
