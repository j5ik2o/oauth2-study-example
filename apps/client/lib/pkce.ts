import { createHash, randomBytes } from "node:crypto";

/**
 * RFC 7636 §4.1 — code_verifier MUST be 43-128 characters of unreserved set.
 * 32 random bytes encoded as base64url gives us 43 characters, the minimum.
 */
export function generateCodeVerifier(): string {
  return randomBytes(32).toString("base64url");
}

/**
 * RFC 7636 §4.2 — S256 transformation:
 *
 *   code_challenge = BASE64URL(SHA256(code_verifier))
 */
export function generateCodeChallenge(codeVerifier: string): string {
  return createHash("sha256").update(codeVerifier).digest("base64url");
}

/** Generates a random URL-safe state / nonce. */
export function generateRandomString(byteLength = 16): string {
  return randomBytes(byteLength).toString("base64url");
}
