import { NextResponse } from "next/server";

import { readCookie } from "@/lib/cookies";
import { callResourceServer } from "@/lib/notesClient";
import {
  buildSessionCookie,
  getSession,
  getSessionCookieName,
} from "@/lib/session";

interface RouteContext {
  params: Promise<{ id: string }>;
}

export async function DELETE(request: Request, ctx: RouteContext) {
  const { id } = await ctx.params;
  return proxy(request, "DELETE", id);
}

export async function PUT(request: Request, ctx: RouteContext) {
  const { id } = await ctx.params;
  return proxy(request, "PUT", id);
}

async function proxy(
  request: Request,
  method: "DELETE" | "PUT",
  id: string,
): Promise<NextResponse> {
  const cookieValue = readCookie(request.headers.get("cookie"), getSessionCookieName());
  const session = getSession(cookieValue);
  if (!session?.data.tokens) {
    return NextResponse.json({ error: "not_authenticated" }, { status: 401 });
  }

  const body = method === "PUT" ? await request.text() : undefined;
  const { response, tokens } = await callResourceServer(session.data.tokens, {
    method,
    path: `/api/notes/${encodeURIComponent(id)}`,
    body,
  });
  session.data.tokens = tokens;

  const text = await response.text();
  const res = new NextResponse(text || null, {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "application/json" },
  });
  res.headers.set("Set-Cookie", buildSessionCookie(session.cookieValue));
  return res;
}
