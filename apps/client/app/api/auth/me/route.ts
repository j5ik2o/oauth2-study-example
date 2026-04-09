import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import { getSession, getSessionCookieName } from "@/lib/session";

export async function GET(request: Request) {
  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getSession(cookieValue);
  if (!session?.data.user) {
    return NextResponse.json({ authenticated: false }, { status: 200 });
  }
  return NextResponse.json({
    authenticated: true,
    user: session.data.user,
    scope: session.data.tokens?.scope,
    accessTokenExpiresAt: session.data.tokens?.accessTokenExpiresAt,
  });
}
