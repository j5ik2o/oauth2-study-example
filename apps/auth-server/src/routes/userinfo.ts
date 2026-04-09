import { Hono } from "hono";

import { verifyLocalAccessToken } from "../crypto/jwt.js";
import { findAccessToken } from "../store/accessTokens.js";
import { findUserById } from "../store/users.js";
import { parseScope } from "../lib/scopes.js";

/**
 * OIDC Core 1.0 §5.3 — UserInfo endpoint.
 *
 *   GET /userinfo
 *   Authorization: Bearer <access_token>
 *
 * Returns the claims that the user has consented to (governed by the scopes
 * present on the token: `profile` → name, `email` → email, etc.). The `sub`
 * claim is always returned.
 */
export const userinfoRouter = new Hono();

userinfoRouter.get("/userinfo", async (c) => {
  const auth = c.req.header("authorization") ?? "";
  if (!auth.toLowerCase().startsWith("bearer ")) {
    return c.json({ error: "invalid_token" }, 401, {
      "WWW-Authenticate": 'Bearer error="invalid_token"',
    });
  }
  const token = auth.slice("bearer ".length);

  let claims;
  try {
    claims = await verifyLocalAccessToken(token);
  } catch {
    return c.json({ error: "invalid_token" }, 401, {
      "WWW-Authenticate": 'Bearer error="invalid_token"',
    });
  }

  const jti = claims.jti;
  if (jti) {
    const record = findAccessToken(jti);
    if (record?.revoked) {
      return c.json({ error: "invalid_token" }, 401, {
        "WWW-Authenticate": 'Bearer error="invalid_token", error_description="revoked"',
      });
    }
  }

  const user = findUserById(String(claims.sub));
  if (!user) {
    return c.json({ error: "invalid_token" }, 401);
  }

  const scopes = parseScope(claims.scope);
  const result: Record<string, unknown> = { sub: user.id };
  if (scopes.includes("profile")) {
    result.name = user.name;
    result.preferred_username = user.username;
  }
  if (scopes.includes("email")) {
    result.email = user.email;
    result.email_verified = true;
  }
  return c.json(result);
});
