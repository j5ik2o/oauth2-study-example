import { Hono } from "hono";

import { getSigningKey } from "../crypto/keys.js";

/**
 * RFC 7517 — JSON Web Key Set.
 *
 * Resource servers fetch this URL to obtain the public keys used to verify
 * access tokens. We expose only one key but the response is still wrapped in
 * the standard `{ keys: [...] }` envelope so clients can iterate by `kid`.
 */
export const jwksRouter = new Hono();

jwksRouter.get("/.well-known/jwks.json", async (c) => {
  const key = await getSigningKey();
  return c.json({ keys: [key.publicJwk] });
});
