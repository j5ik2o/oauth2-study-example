/**
 * Bookkeeping for issued access tokens.
 *
 * Access tokens themselves are JWTs, so a resource server can verify them
 * statelessly using the JWKS. But the auth server still needs a *list* of
 * issued tokens for two reasons:
 *
 *   1. /introspect (RFC 7662) needs to report `active=false` for revoked
 *      tokens that haven't yet expired.
 *   2. /revoke (RFC 7009) needs somewhere to flip the bit.
 *
 * We key by `jti` (the unique JWT id) — never by the raw JWT — so even if a
 * resource server somehow leaks the token, the lookup table here doesn't
 * contain the token contents.
 */

export interface AccessTokenRecord {
  jti: string;
  userId: string;
  clientId: string;
  scope: string;
  expiresAt: number; // unix seconds
  revoked: boolean;
}

const records = new Map<string, AccessTokenRecord>();

export function trackAccessToken(record: Omit<AccessTokenRecord, "revoked">): void {
  records.set(record.jti, { ...record, revoked: false });
}

export function findAccessToken(jti: string): AccessTokenRecord | undefined {
  return records.get(jti);
}

export function revokeAccessToken(jti: string): boolean {
  const record = records.get(jti);
  if (!record) return false;
  record.revoked = true;
  return true;
}

/** Test helper. Not part of the public API. */
export function _resetAccessTokens(): void {
  records.clear();
}
