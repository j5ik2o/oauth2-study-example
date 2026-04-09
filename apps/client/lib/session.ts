import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

import { config } from "./config.js";

/**
 * Session storage for the OAuth2 client.
 *
 * The cookie is opaque: it carries an HMAC-signed session id (`sid.sig`). The
 * actual tokens live in a process-wide Map. This is the simplest design that
 *
 *   - keeps tokens out of the browser
 *   - survives navigation between Server Components and Route Handlers
 *   - lets us mutate the session (e.g. after refreshing the access token)
 *
 * The trade-off is that sessions are lost on dev-server restart. We pin the
 * Map to `globalThis` so HMR doesn't blow it away on every save.
 */

export interface UserInfo {
  sub: string;
  name?: string;
  email?: string;
  preferred_username?: string;
}

export interface OAuthTokens {
  accessToken: string;
  accessTokenExpiresAt: number; // unix seconds
  refreshToken?: string;
  idToken?: string;
  scope: string;
}

export interface PendingFlow {
  state: string;
  codeVerifier: string;
  nonce: string;
  /** Where to send the user after a successful callback. */
  returnTo: string;
}

export interface SessionData {
  /** Set after the OAuth flow finishes. */
  tokens?: OAuthTokens;
  user?: UserInfo;
  /** Set when the user starts a flow; cleared on callback. */
  pending?: PendingFlow;
}

const SESSION_COOKIE_NAME = "oauth2_study_sid";

interface SessionStore {
  data: Map<string, SessionData>;
}

const globalKey = "__oauth2StudySessionStore__" as const;
const g = globalThis as unknown as Record<string, unknown>;
if (!g[globalKey]) {
  g[globalKey] = { data: new Map<string, SessionData>() } satisfies SessionStore;
}
const store = g[globalKey] as SessionStore;

function sign(value: string): string {
  return createHmac("sha256", config.sessionSecret).update(value).digest("base64url");
}

function safeEquals(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function encodeCookie(sid: string): string {
  return `${sid}.${sign(sid)}`;
}

function decodeCookie(cookieValue: string): string | undefined {
  const idx = cookieValue.lastIndexOf(".");
  if (idx <= 0) return undefined;
  const sid = cookieValue.slice(0, idx);
  const sig = cookieValue.slice(idx + 1);
  if (!safeEquals(sig, sign(sid))) return undefined;
  return sid;
}

export interface ResolvedSession {
  sid: string;
  cookieValue: string;
  data: SessionData;
}

/**
 * Returns the existing session for the given cookie, or creates a fresh one.
 * Always returns a session — there's no anonymous-user / not-yet-issued state.
 */
export function getOrCreateSession(rawCookie: string | undefined): ResolvedSession {
  const sid = rawCookie ? decodeCookie(rawCookie) : undefined;
  if (sid && store.data.has(sid)) {
    return { sid, cookieValue: encodeCookie(sid), data: store.data.get(sid)! };
  }
  const newSid = randomBytes(24).toString("base64url");
  const data: SessionData = {};
  store.data.set(newSid, data);
  return { sid: newSid, cookieValue: encodeCookie(newSid), data };
}

/** Returns an existing session or undefined (no creation). */
export function getSession(rawCookie: string | undefined): ResolvedSession | undefined {
  if (!rawCookie) return undefined;
  const sid = decodeCookie(rawCookie);
  if (!sid) return undefined;
  const data = store.data.get(sid);
  if (!data) return undefined;
  return { sid, cookieValue: encodeCookie(sid), data };
}

export function destroySession(rawCookie: string | undefined): void {
  if (!rawCookie) return;
  const sid = decodeCookie(rawCookie);
  if (sid) store.data.delete(sid);
}

export function getSessionCookieName(): string {
  return SESSION_COOKIE_NAME;
}

export function buildSessionCookie(cookieValue: string): string {
  // SameSite=Lax so the OAuth callback redirect (top-level GET) sends the cookie.
  // No Secure flag — local dev over HTTP.
  return [
    `${SESSION_COOKIE_NAME}=${cookieValue}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${60 * 60 * 8}`, // 8 hours
  ].join("; ");
}

export function buildClearedSessionCookie(): string {
  return [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0",
  ].join("; ");
}
