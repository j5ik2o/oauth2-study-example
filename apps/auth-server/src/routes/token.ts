import { Hono, type Context } from "hono";

import { authenticateClient } from "../lib/clientAuth.js";
import { OAuthError } from "../lib/errors.js";
import { parseScope, scopeIsSubset } from "../lib/scopes.js";
import { signAccessToken, signIdToken } from "../crypto/jwt.js";
import { verifyPkceS256 } from "../crypto/pkce.js";
import { consumeAuthorizationCode } from "../store/authCodes.js";
import {
  issueRefreshToken,
  rotateRefreshToken,
} from "../store/refreshTokens.js";
import { trackAccessToken } from "../store/accessTokens.js";
import { findUserById } from "../store/users.js";
import { config } from "../config.js";

export const tokenRouter = new Hono();

/**
 * RFC 6749 §3.2 — token endpoint. Accepts:
 *
 *   - grant_type=authorization_code  (with PKCE verification)
 *   - grant_type=refresh_token       (with rotation + reuse detection)
 *
 * Errors are returned as JSON with the standard `error` / `error_description`
 * fields. We never throw raw exceptions out of this handler — every error path
 * goes through the OAuthError → JSON conversion at the bottom.
 */
tokenRouter.post("/token", async (c) => {
  try {
    const client = await authenticateClient(c);
    const body = await c.req.parseBody();
    const grantType = typeof body.grant_type === "string" ? body.grant_type : undefined;

    // No-store / no-cache: token responses must not be cached (RFC 6749 §5.1).
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");

    if (grantType === "authorization_code") {
      return await handleAuthorizationCodeGrant(c, body, client);
    }
    if (grantType === "refresh_token") {
      return await handleRefreshTokenGrant(c, body, client);
    }

    throw new OAuthError("unsupported_grant_type", `grant_type=${grantType ?? ""} is not supported`);
  } catch (err) {
    if (err instanceof OAuthError) {
      return c.json(err.toJSON(), err.status as 400 | 401);
    }
    console.error("[/token] unexpected error", err);
    return c.json({ error: "server_error", error_description: "unexpected error" }, 500);
  }
});

async function handleAuthorizationCodeGrant(
  c: Context,
  body: Record<string, unknown>,
  client: Awaited<ReturnType<typeof authenticateClient>>,
) {
  const code = typeof body.code === "string" ? body.code : undefined;
  const redirectUri = typeof body.redirect_uri === "string" ? body.redirect_uri : undefined;
  const codeVerifier = typeof body.code_verifier === "string" ? body.code_verifier : undefined;

  if (!code) throw new OAuthError("invalid_request", "code is required");
  if (!redirectUri) throw new OAuthError("invalid_request", "redirect_uri is required");

  const record = consumeAuthorizationCode(code);
  if (!record) {
    throw new OAuthError("invalid_grant", "authorization code is invalid or expired");
  }

  if (record.clientId !== client.clientId) {
    throw new OAuthError("invalid_grant", "authorization code was issued to a different client");
  }
  if (record.redirectUri !== redirectUri) {
    throw new OAuthError("invalid_grant", "redirect_uri does not match");
  }

  // PKCE — required for any client that has it enforced (in our case all of them).
  if (client.requirePkce) {
    if (!codeVerifier) {
      throw new OAuthError("invalid_request", "code_verifier is required");
    }
    if (!verifyPkceS256(codeVerifier, record.codeChallenge)) {
      throw new OAuthError("invalid_grant", "PKCE verification failed");
    }
  }

  const user = findUserById(record.userId);
  if (!user) {
    throw new OAuthError("invalid_grant", "user no longer exists");
  }

  const scopes = parseScope(record.scope);

  const accessToken = await signAccessToken({
    sub: user.id,
    scope: scopes.join(" "),
    clientId: client.clientId,
  });
  trackAccessToken({
    jti: accessToken.jti,
    userId: user.id,
    clientId: client.clientId,
    scope: scopes.join(" "),
    expiresAt: accessToken.expiresAt,
  });

  const responseBody: Record<string, unknown> = {
    access_token: accessToken.jwt,
    token_type: "Bearer",
    expires_in: config.accessTokenTtlSeconds,
    scope: scopes.join(" "),
  };

  // OIDC: include id_token whenever `openid` is in the granted scopes.
  if (scopes.includes("openid")) {
    responseBody.id_token = await signIdToken({
      sub: user.id,
      audience: client.clientId,
      nonce: record.nonce,
      authTime: record.authTime,
      name: scopes.includes("profile") ? user.name : undefined,
      email: scopes.includes("email") ? user.email : undefined,
    });
  }

  // RFC 6749 §1.5: refresh tokens are only issued when offline_access is
  // requested (or, more loosely, when the AS feels like it). We use the
  // explicit `offline_access` rule because that's what OIDC mandates.
  if (scopes.includes("offline_access")) {
    const refresh = issueRefreshToken({
      clientId: client.clientId,
      userId: user.id,
      scope: scopes.join(" "),
    });
    responseBody.refresh_token = refresh.token;
  }

  return c.json(responseBody, 200);
}

async function handleRefreshTokenGrant(
  c: Context,
  body: Record<string, unknown>,
  client: Awaited<ReturnType<typeof authenticateClient>>,
) {
  const refreshToken = typeof body.refresh_token === "string" ? body.refresh_token : undefined;
  if (!refreshToken) throw new OAuthError("invalid_request", "refresh_token is required");

  const result = rotateRefreshToken(refreshToken);
  if (!result.ok) {
    // Reuse detection or expired/unknown — all map to invalid_grant per RFC.
    throw new OAuthError("invalid_grant", `refresh token is not valid (${result.reason})`);
  }

  if (result.previous.clientId !== client.clientId) {
    throw new OAuthError("invalid_grant", "refresh token was issued to a different client");
  }

  const user = findUserById(result.previous.userId);
  if (!user) {
    throw new OAuthError("invalid_grant", "user no longer exists");
  }

  // Optionally allow narrowing of scopes on refresh (RFC 6749 §6).
  let scopes = parseScope(result.previous.scope);
  if (typeof body.scope === "string" && body.scope.length > 0) {
    const requested = parseScope(body.scope);
    if (!scopeIsSubset(requested, scopes)) {
      throw new OAuthError("invalid_scope", "requested scope must be a subset of the original");
    }
    scopes = requested;
  }

  const accessToken = await signAccessToken({
    sub: user.id,
    scope: scopes.join(" "),
    clientId: client.clientId,
  });
  trackAccessToken({
    jti: accessToken.jti,
    userId: user.id,
    clientId: client.clientId,
    scope: scopes.join(" "),
    expiresAt: accessToken.expiresAt,
  });

  const responseBody: Record<string, unknown> = {
    access_token: accessToken.jwt,
    token_type: "Bearer",
    expires_in: config.accessTokenTtlSeconds,
    scope: scopes.join(" "),
    refresh_token: result.next.token,
  };

  if (scopes.includes("openid")) {
    responseBody.id_token = await signIdToken({
      sub: user.id,
      audience: client.clientId,
      authTime: Math.floor(Date.now() / 1000),
      name: scopes.includes("profile") ? user.name : undefined,
      email: scopes.includes("email") ? user.email : undefined,
    });
  }

  return c.json(responseBody, 200);
}
