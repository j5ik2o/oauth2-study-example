import { config } from "../config.js";
import { generateRandomToken } from "../crypto/ids.js";

/**
 * Login session for the user's browser interaction with the *authorization
 * server's* HTML pages (login form / consent form). This is independent from
 * the OAuth client's own session — even after the user has approved the
 * client, the auth server still remembers them so they don't have to re-enter
 * credentials on the next /authorize request.
 */
export interface LoginSession {
  id: string;
  userId: string;
  authTime: number;
  expiresAt: number;
}

const sessions = new Map<string, LoginSession>();

const COOKIE_NAME = "auth_session";

export function getSessionCookieName(): string {
  return COOKIE_NAME;
}

export function createLoginSession(userId: string): LoginSession {
  const now = Math.floor(Date.now() / 1000);
  const id = generateRandomToken(32);
  const session: LoginSession = {
    id,
    userId,
    authTime: now,
    expiresAt: now + config.loginSessionTtlSeconds,
  };
  sessions.set(id, session);
  return session;
}

export function findLoginSession(sessionId: string | undefined): LoginSession | undefined {
  if (!sessionId) return undefined;
  const session = sessions.get(sessionId);
  if (!session) return undefined;
  if (session.expiresAt < Math.floor(Date.now() / 1000)) {
    sessions.delete(sessionId);
    return undefined;
  }
  return session;
}

export function destroyLoginSession(sessionId: string | undefined): void {
  if (sessionId) sessions.delete(sessionId);
}

/** Test helper. Not part of the public API. */
export function _resetSessions(): void {
  sessions.clear();
}
