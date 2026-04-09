import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import {
  decodeJwtPayload,
  exchangeCodeForTokens,
  fetchUserInfo,
} from "@/lib/oauth";
import {
  buildSessionCookie,
  destroySession,
  getSession,
  getSessionCookieName,
} from "@/lib/session";

/**
 * OAuth2 callback. The auth server has redirected the browser back to us
 * with `code` and `state`. We must:
 *
 *   1. Recover the per-flow state from the user's session.
 *   2. Verify `state` matches (CSRF protection — RFC 6749 §10.12).
 *   3. Exchange `code` for tokens, sending the PKCE verifier.
 *   4. Verify the ID token's nonce matches what we sent.
 *   5. Persist the tokens in the session and bounce the user to `returnTo`.
 *
 * Failures here are deliberately verbose so it's easy to learn from mistakes
 * during development. A real client would render a friendlier error page.
 */
export async function GET(request: Request) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const error = url.searchParams.get("error");

  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getSession(cookieValue);
  if (!session || !session.data.pending) {
    return NextResponse.json(
      { error: "no_pending_flow", message: "no in-flight OAuth flow for this session" },
      { status: 400 },
    );
  }

  const pending = session.data.pending;

  // The auth server redirected back with an error (e.g. user denied consent).
  if (error) {
    destroySession(cookieValue);
    return NextResponse.json(
      {
        error,
        error_description: url.searchParams.get("error_description") ?? null,
      },
      { status: 400 },
    );
  }

  if (!code || !state) {
    return NextResponse.json(
      { error: "invalid_response", message: "code or state missing" },
      { status: 400 },
    );
  }
  if (state !== pending.state) {
    return NextResponse.json(
      { error: "state_mismatch", message: "state did not match — possible CSRF" },
      { status: 400 },
    );
  }

  let tokens;
  try {
    tokens = await exchangeCodeForTokens({ code, codeVerifier: pending.codeVerifier });
  } catch (err) {
    return NextResponse.json(
      {
        error: "token_exchange_failed",
        message: err instanceof Error ? err.message : "unknown",
      },
      { status: 502 },
    );
  }

  // Verify id_token nonce matches what we sent (replay protection).
  if (tokens.idToken) {
    try {
      const payload = decodeJwtPayload<{ nonce?: string }>(tokens.idToken);
      if (payload.nonce !== pending.nonce) {
        return NextResponse.json(
          { error: "nonce_mismatch", message: "id_token nonce did not match" },
          { status: 400 },
        );
      }
    } catch (err) {
      return NextResponse.json(
        { error: "invalid_id_token", message: err instanceof Error ? err.message : "unknown" },
        { status: 400 },
      );
    }
  }

  let user;
  try {
    user = await fetchUserInfo(tokens.accessToken);
  } catch (err) {
    return NextResponse.json(
      { error: "userinfo_failed", message: err instanceof Error ? err.message : "unknown" },
      { status: 502 },
    );
  }

  session.data.tokens = tokens;
  session.data.user = user;
  delete session.data.pending;

  const res = NextResponse.redirect(new URL(pending.returnTo, url.origin), 302);
  res.headers.set("Set-Cookie", buildSessionCookie(session.cookieValue));
  return res;
}
