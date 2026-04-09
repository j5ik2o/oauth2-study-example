/**
 * Tiny cookie header parser. We don't need to handle attributes (path, etc.)
 * because we only care about reading values out of the request's `Cookie:`
 * header.
 */
export function readCookie(header: string | null, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${name}=`)) {
      return trimmed.slice(name.length + 1);
    }
  }
  return undefined;
}
