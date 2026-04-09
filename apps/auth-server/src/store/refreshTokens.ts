import { config } from "../config.js";
import { generateRandomToken } from "../crypto/ids.js";

/**
 * Refresh tokens with rotation + reuse detection.
 *
 * Each issued refresh token belongs to a "family" identified by `familyId`.
 * When a refresh token is exchanged for a new one, the old one is marked
 * `used` and a new token is issued in the same family. If a token marked
 * `used` is presented again, the entire family is revoked — this is the
 * standard mitigation for stolen refresh tokens (OAuth 2.1 §6.1).
 */

export interface RefreshTokenRecord {
  token: string;
  familyId: string;
  clientId: string;
  userId: string;
  scope: string;
  /** unix seconds when this token expires (independent of `used`). */
  expiresAt: number;
  used: boolean;
  /** When the family is compromised, every token in it is revoked. */
  revoked: boolean;
}

const tokens = new Map<string, RefreshTokenRecord>();

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** Issues a brand new refresh token in a fresh family. */
export function issueRefreshToken(args: {
  clientId: string;
  userId: string;
  scope: string;
}): RefreshTokenRecord {
  const familyId = generateRandomToken(16);
  return issueInFamily(familyId, args);
}

/** Issues a successor token in an existing family (used by rotation). */
function issueInFamily(
  familyId: string,
  args: { clientId: string; userId: string; scope: string },
): RefreshTokenRecord {
  const token = generateRandomToken(32);
  const record: RefreshTokenRecord = {
    token,
    familyId,
    clientId: args.clientId,
    userId: args.userId,
    scope: args.scope,
    expiresAt: nowSec() + config.refreshTokenTtlSeconds,
    used: false,
    revoked: false,
  };
  tokens.set(token, record);
  return record;
}

export interface RotateOk {
  ok: true;
  next: RefreshTokenRecord;
  previous: RefreshTokenRecord;
}

export interface RotateError {
  ok: false;
  reason: "unknown" | "expired" | "revoked" | "reuse";
}

/**
 * Validates and rotates a refresh token. Implements reuse detection: if the
 * incoming token has already been used, the entire family is revoked and the
 * caller MUST refuse to issue any tokens.
 */
export function rotateRefreshToken(presentedToken: string): RotateOk | RotateError {
  const existing = tokens.get(presentedToken);
  if (!existing) return { ok: false, reason: "unknown" };

  if (existing.revoked) return { ok: false, reason: "revoked" };
  if (existing.expiresAt < nowSec()) return { ok: false, reason: "expired" };

  if (existing.used) {
    // Reuse detected — burn the whole family.
    revokeFamily(existing.familyId);
    return { ok: false, reason: "reuse" };
  }

  existing.used = true;
  const next = issueInFamily(existing.familyId, {
    clientId: existing.clientId,
    userId: existing.userId,
    scope: existing.scope,
  });

  return { ok: true, next, previous: existing };
}

/** Revoke a single refresh token (RFC 7009). */
export function revokeRefreshToken(token: string): boolean {
  const record = tokens.get(token);
  if (!record) return false;
  record.revoked = true;
  return true;
}

/** Revoke every refresh token belonging to a given family. */
export function revokeFamily(familyId: string): void {
  for (const record of tokens.values()) {
    if (record.familyId === familyId) {
      record.revoked = true;
    }
  }
}

export function findRefreshToken(token: string): RefreshTokenRecord | undefined {
  return tokens.get(token);
}

/** Test helper. Not part of the public API. */
export function _resetRefreshTokens(): void {
  tokens.clear();
}
