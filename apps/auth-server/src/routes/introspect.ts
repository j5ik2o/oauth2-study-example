import { Hono } from "hono";

import { authenticateClient } from "../lib/clientAuth.js";
import { OAuthError } from "../lib/errors.js";
import { verifyLocalAccessToken } from "../crypto/jwt.js";
import { findAccessToken } from "../store/accessTokens.js";
import { findRefreshToken } from "../store/refreshTokens.js";
import { config } from "../config.js";

/**
 * RFC 7662 — token introspection.
 *
 * A protected resource (or the client itself) can ask the auth server "is
 * this token still good, and what does it represent?". The response is
 * `{ active: boolean, ...claims }`. We respond with `active=false` for
 * unknown / expired / revoked tokens.
 *
 * The endpoint is itself client-authenticated so random callers can't probe
 * the validity of arbitrary tokens.
 */
export const introspectRouter = new Hono();

introspectRouter.post("/introspect", async (c) => {
  try {
    await authenticateClient(c);
    const body = await c.req.parseBody();
    const token = typeof body.token === "string" ? body.token : undefined;
    if (!token) throw new OAuthError("invalid_request", "token is required");

    // Try access token first.
    try {
      const claims = await verifyLocalAccessToken(token);
      if (typeof claims.jti === "string") {
        const record = findAccessToken(claims.jti);
        if (record?.revoked) {
          return c.json({ active: false });
        }
      }
      return c.json({
        active: true,
        token_type: "Bearer",
        scope: claims.scope,
        client_id: claims.client_id,
        sub: claims.sub,
        iss: claims.iss,
        aud: claims.aud,
        exp: claims.exp,
        iat: claims.iat,
        jti: claims.jti,
      });
    } catch {
      // Not an access token (or expired). Fall through to refresh token check.
    }

    const refreshRecord = findRefreshToken(token);
    if (refreshRecord && !refreshRecord.revoked && !refreshRecord.used) {
      const now = Math.floor(Date.now() / 1000);
      if (refreshRecord.expiresAt > now) {
        return c.json({
          active: true,
          token_type: "refresh_token",
          scope: refreshRecord.scope,
          client_id: refreshRecord.clientId,
          sub: refreshRecord.userId,
          iss: config.issuer,
          exp: refreshRecord.expiresAt,
        });
      }
    }

    return c.json({ active: false });
  } catch (err) {
    if (err instanceof OAuthError) {
      return c.json(err.toJSON(), err.status as 400 | 401);
    }
    return c.json({ error: "server_error" }, 500);
  }
});
