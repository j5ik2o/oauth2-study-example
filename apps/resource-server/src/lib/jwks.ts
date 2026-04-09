import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";

import { config } from "../config.js";

/**
 * JWKS verification configured by `createResourceServer({ jwksUri, issuer,
 * audience })`. Tests can construct the server with their own values; the
 * production entrypoint just uses defaults from `config`.
 */

export interface JwtVerifierConfig {
  jwksUri: string;
  issuer: string;
  audience: string;
}

export interface AccessTokenClaims extends JWTPayload {
  scope?: string;
  client_id?: string;
}

export type AccessTokenVerifier = (token: string) => Promise<AccessTokenClaims>;

export function createAccessTokenVerifier(opts: JwtVerifierConfig): AccessTokenVerifier {
  const jwks = createRemoteJWKSet(new URL(opts.jwksUri), {
    cooldownDuration: 5_000,
  });
  return async (token) => {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: opts.issuer,
      audience: opts.audience,
      algorithms: ["RS256"],
    });
    return payload as AccessTokenClaims;
  };
}

/** Default verifier built from environment variables / config. */
export const defaultVerifier: AccessTokenVerifier = createAccessTokenVerifier({
  jwksUri: config.jwksUri,
  issuer: config.issuer,
  audience: config.audience,
});
