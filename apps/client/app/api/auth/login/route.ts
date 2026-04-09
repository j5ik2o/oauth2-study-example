import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import { buildAuthorizationUrl } from "@/lib/oauth";
import {
  buildSessionCookie,
  getOrCreateSession,
  getSessionCookieName,
} from "@/lib/session";
import {
  generateCodeChallenge,
  generateCodeVerifier,
  generateRandomString,
} from "@/lib/pkce";

/**
 * Step 1 of the OAuth2 flow on the client side:
 *
 *   - generate a fresh state, nonce, and PKCE pair
 *   - persist them in the user's session (server-side)
 *   - redirect the user-agent to the authorization endpoint
 *
 * The browser doesn't see any of the secret material — only the resulting
 * /authorize URL.
 */
export async function GET(request: Request) {
  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getOrCreateSession(cookieValue);

  const state = generateRandomString();
  const nonce = generateRandomString();
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);

  session.data.pending = {
    state,
    nonce,
    codeVerifier,
    returnTo: new URL(request.url).searchParams.get("return_to") ?? "/notes",
  };

  const redirectUrl = buildAuthorizationUrl({ state, nonce, codeChallenge });

  const res = NextResponse.redirect(redirectUrl, 302);
  res.headers.set("Set-Cookie", buildSessionCookie(session.cookieValue));
  return res;
}
