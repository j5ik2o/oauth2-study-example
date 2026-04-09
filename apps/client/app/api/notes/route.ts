import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import { callResourceServer } from "@/lib/notesClient";
import {
  buildSessionCookie,
  getSession,
  getSessionCookieName,
} from "@/lib/session";

/**
 * Proxy from the browser to the resource server's /api/notes.
 *
 * The browser never sees the access token; we attach it server-side. If the
 * resource server returns 401 we transparently refresh the token and replay.
 */
export async function GET(request: Request) {
  return proxy(request, "GET");
}

export async function POST(request: Request) {
  return proxy(request, "POST");
}

async function proxy(request: Request, method: "GET" | "POST"): Promise<NextResponse> {
  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getSession(cookieValue);
  if (!session?.data.tokens) {
    return NextResponse.json({ error: "not_authenticated" }, { status: 401 });
  }

  const body = method === "POST" ? await request.text() : undefined;
  const { response, tokens } = await callResourceServer(session.data.tokens, {
    method,
    path: "/api/notes",
    body,
  });

  // Persist potentially-refreshed tokens.
  session.data.tokens = tokens;

  const text = await response.text();
  const res = new NextResponse(text || null, {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "application/json" },
  });
  res.headers.set("Set-Cookie", buildSessionCookie(session.cookieValue));
  return res;
}
