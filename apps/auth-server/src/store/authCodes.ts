import { config } from "../config.js";
import { generateRandomToken } from "../crypto/ids.js";

/**
 * Authorization codes have a tight TTL (60s by default) and are single-use.
 * Once exchanged at /token they are removed from the store.
 *
 * RFC 6749 §10.5: "The authorization code MUST be short lived and single-use.
 *  If the authorization server observes multiple attempts to exchange an
 *  authorization code for an access token, the authorization server SHOULD
 *  attempt to revoke all access tokens already granted based on the
 *  compromised authorization code."
 */

export interface AuthorizationCode {
  code: string;
  clientId: string;
  redirectUri: string;
  userId: string;
  scope: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  nonce?: string;
  authTime: number;
  expiresAt: number; // unix seconds
}

const codes = new Map<string, AuthorizationCode>();

export function issueAuthorizationCode(args: {
  clientId: string;
  redirectUri: string;
  userId: string;
  scope: string;
  codeChallenge: string;
  nonce?: string;
}): AuthorizationCode {
  const code = generateRandomToken(32);
  const now = Math.floor(Date.now() / 1000);
  const record: AuthorizationCode = {
    code,
    clientId: args.clientId,
    redirectUri: args.redirectUri,
    userId: args.userId,
    scope: args.scope,
    codeChallenge: args.codeChallenge,
    codeChallengeMethod: "S256",
    nonce: args.nonce,
    authTime: now,
    expiresAt: now + config.authorizationCodeTtlSeconds,
  };
  codes.set(code, record);
  return record;
}

/**
 * Atomically consumes an authorization code: returns it once, then deletes it.
 * Returns undefined if the code is unknown or expired.
 */
export function consumeAuthorizationCode(code: string): AuthorizationCode | undefined {
  const record = codes.get(code);
  if (!record) return undefined;
  codes.delete(code);
  if (record.expiresAt < Math.floor(Date.now() / 1000)) return undefined;
  return record;
}

/** Test helper. Not part of the public API. */
export function _resetAuthCodes(): void {
  codes.clear();
}
