import { SignJWT, jwtVerify, type JWTPayload } from "jose";

import { config } from "../config.js";
import { getSigningKey } from "./keys.js";
import { generateRandomToken } from "./ids.js";

/**
 * Claims that we put in our access tokens. The shape is intentionally minimal:
 *
 *   iss      issuer (this server)
 *   sub      end-user id
 *   aud      resource server identifier
 *   exp/iat  expiry / issued-at (seconds)
 *   jti      unique token id, used by /revoke and /introspect
 *   scope    space-delimited scopes the access token is good for
 *   client_id which OAuth client requested it
 */
export interface AccessTokenClaims extends JWTPayload {
  scope: string;
  client_id: string;
}

/**
 * OIDC Core 1.0 §2 — minimal ID token claims.
 */
export interface IdTokenClaims extends JWTPayload {
  nonce?: string;
  auth_time?: number;
  name?: string;
  email?: string;
}

export interface IssuedAccessToken {
  jwt: string;
  jti: string;
  expiresAt: number; // unix seconds
}

export async function signAccessToken(args: {
  sub: string;
  scope: string;
  clientId: string;
}): Promise<IssuedAccessToken> {
  const key = await getSigningKey();
  const jti = generateRandomToken(16);
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + config.accessTokenTtlSeconds;

  const jwt = await new SignJWT({
    scope: args.scope,
    client_id: args.clientId,
  } satisfies AccessTokenClaims)
    .setProtectedHeader({ alg: "RS256", kid: key.kid, typ: "at+jwt" })
    .setIssuer(config.issuer)
    .setSubject(args.sub)
    .setAudience(config.resourceServerAudience)
    .setIssuedAt(iat)
    .setExpirationTime(exp)
    .setJti(jti)
    .sign(key.privateKey);

  return { jwt, jti, expiresAt: exp };
}

export async function signIdToken(args: {
  sub: string;
  audience: string; // OIDC: aud is the client_id
  nonce?: string;
  authTime: number;
  name?: string;
  email?: string;
}): Promise<string> {
  const key = await getSigningKey();
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + config.idTokenTtlSeconds;

  return await new SignJWT({
    nonce: args.nonce,
    auth_time: args.authTime,
    name: args.name,
    email: args.email,
  } satisfies IdTokenClaims)
    .setProtectedHeader({ alg: "RS256", kid: key.kid, typ: "JWT" })
    .setIssuer(config.issuer)
    .setSubject(args.sub)
    .setAudience(args.audience)
    .setIssuedAt(iat)
    .setExpirationTime(exp)
    .sign(key.privateKey);
}

/**
 * Used by /introspect and /userinfo to verify access tokens that were issued
 * by *this* server. Resource servers should ideally fetch the JWKS over HTTP,
 * but inside the auth-server itself we can just verify with the local key.
 */
export async function verifyLocalAccessToken(token: string): Promise<AccessTokenClaims> {
  const key = await getSigningKey();
  const { payload } = await jwtVerify(token, key.publicKey, {
    issuer: config.issuer,
    audience: config.resourceServerAudience,
  });
  return payload as AccessTokenClaims;
}
