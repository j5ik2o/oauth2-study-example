import { createHash } from "node:crypto";

/**
 * RFC 7636 §4.6 — PKCE verification.
 *
 *   code_challenge == BASE64URL(SHA256(code_verifier))
 *
 * Only the S256 method is supported here. The "plain" method is technically
 * allowed by the RFC but is strongly discouraged and we don't want to teach it.
 */
export function verifyPkceS256(codeVerifier: string, codeChallenge: string): boolean {
  const hash = createHash("sha256").update(codeVerifier).digest();
  const computed = hash.toString("base64url");
  return timingSafeEqualString(computed, codeChallenge);
}

/**
 * Constant-time string comparison. The crypto.timingSafeEqual API requires
 * equal-length buffers, so we early-out on length mismatch. The mismatch
 * itself does NOT leak the secret because the challenge is public.
 */
function timingSafeEqualString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
