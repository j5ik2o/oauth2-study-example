import { Hono } from "hono";

import { authenticateClient } from "../lib/clientAuth.js";
import { OAuthError } from "../lib/errors.js";
import { verifyLocalAccessToken } from "../crypto/jwt.js";
import { findRefreshToken, revokeRefreshToken } from "../store/refreshTokens.js";
import { revokeAccessToken } from "../store/accessTokens.js";

/**
 * RFC 7009 — token revocation. The client tells us "this token is no longer
 * needed, please invalidate it". We support both refresh tokens (looked up
 * by string) and access tokens (looked up by `jti` after JWT verification).
 *
 * Per the RFC, the response is always 200 OK regardless of whether the token
 * existed — to avoid leaking information about which tokens are valid.
 */
export const revokeRouter = new Hono();

revokeRouter.post("/revoke", async (c) => {
  try {
    const client = await authenticateClient(c);
    const body = await c.req.parseBody();
    const token = typeof body.token === "string" ? body.token : undefined;
    if (!token) {
      throw new OAuthError("invalid_request", "token is required");
    }
    const hint = typeof body.token_type_hint === "string" ? body.token_type_hint : undefined;

    // Try refresh token first (cheap lookup), then access token.
    if (hint !== "access_token") {
      const refreshRecord = findRefreshToken(token);
      if (refreshRecord) {
        if (refreshRecord.clientId === client.clientId) {
          revokeRefreshToken(token);
        }
        return c.body(null, 200);
      }
    }

    // Treat it as an access token.
    try {
      const claims = await verifyLocalAccessToken(token);
      if (claims.client_id === client.clientId && typeof claims.jti === "string") {
        revokeAccessToken(claims.jti);
      }
    } catch {
      // Per RFC 7009, return 200 even for unknown tokens.
    }
    return c.body(null, 200);
  } catch (err) {
    if (err instanceof OAuthError) {
      return c.json(err.toJSON(), err.status as 400 | 401);
    }
    return c.json({ error: "server_error" }, 500);
  }
});
