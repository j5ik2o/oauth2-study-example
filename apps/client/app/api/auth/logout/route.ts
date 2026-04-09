import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import { revokeToken } from "@/lib/oauth";
import {
  buildClearedSessionCookie,
  destroySession,
  getSession,
  getSessionCookieName,
} from "@/lib/session";

/**
 * Logout. We:
 *
 *   1. Best-effort revoke the refresh token (and access token) at the auth
 *      server, so a stolen copy can no longer be used.
 *   2. Delete the server-side session.
 *   3. Clear the session cookie.
 *
 * Errors from the auth server during revocation are swallowed because RFC
 * 7009 says the response is always 200 anyway.
 */
export async function POST(request: Request) {
  return doLogout(request);
}

// GET is supported too so the React UI can use a plain anchor tag.
export async function GET(request: Request) {
  return doLogout(request);
}

async function doLogout(request: Request): Promise<NextResponse> {
  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getSession(cookieValue);

  if (session?.data.tokens?.refreshToken) {
    try {
      await revokeToken(session.data.tokens.refreshToken, "refresh_token");
    } catch {
      // ignore
    }
  }
  if (session?.data.tokens?.accessToken) {
    try {
      await revokeToken(session.data.tokens.accessToken, "access_token");
    } catch {
      // ignore
    }
  }

  destroySession(cookieValue);

  const res = NextResponse.redirect(new URL("/", request.url), 302);
  res.headers.set("Set-Cookie", buildClearedSessionCookie());
  return res;
}
