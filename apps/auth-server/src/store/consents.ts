/**
 * Records that user X has approved client Y for scope Z. Once recorded the
 * /authorize endpoint can skip the consent screen on subsequent requests as
 * long as the requested scopes are a subset of the granted scopes.
 */

interface ConsentRecord {
  userId: string;
  clientId: string;
  scopes: Set<string>;
}

const consents = new Map<string, ConsentRecord>();

function key(userId: string, clientId: string): string {
  return `${userId}|${clientId}`;
}

export function recordConsent(userId: string, clientId: string, scopes: string[]): void {
  const k = key(userId, clientId);
  const existing = consents.get(k);
  if (existing) {
    for (const s of scopes) existing.scopes.add(s);
    return;
  }
  consents.set(k, { userId, clientId, scopes: new Set(scopes) });
}

export function hasConsent(userId: string, clientId: string, requestedScopes: string[]): boolean {
  const record = consents.get(key(userId, clientId));
  if (!record) return false;
  return requestedScopes.every((s) => record.scopes.has(s));
}

export function revokeConsent(userId: string, clientId: string): void {
  consents.delete(key(userId, clientId));
}

/** Test helper. Not part of the public API. */
export function _resetConsents(): void {
  consents.clear();
}
