import { randomBytes } from "node:crypto";

/**
 * Generates a base64url-encoded random string suitable for use as an
 * opaque identifier (authorization codes, refresh tokens, jti, etc.).
 *
 * @param byteLength number of bytes of entropy (default 32 = 256 bits)
 */
export function generateRandomToken(byteLength = 32): string {
  return randomBytes(byteLength).toString("base64url");
}
