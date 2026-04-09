/**
 * Scope helpers. RFC 6749 §3.3 says scopes are space-delimited strings.
 */

export function parseScope(scope: string | undefined): string[] {
  if (!scope) return [];
  return scope
    .split(/\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function joinScope(scopes: readonly string[]): string {
  return scopes.join(" ");
}

export function scopeIsSubset(
  requested: readonly string[],
  allowed: readonly string[],
): boolean {
  return requested.every((s) => allowed.includes(s));
}
