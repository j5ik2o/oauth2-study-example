import type { Context } from "hono";

import { findClient, type OAuthClient } from "../store/clients.js";
import { OAuthError } from "./errors.js";

/**
 * Authenticates the OAuth2 client at the token endpoint. RFC 6749 §2.3.1
 * permits two methods for confidential clients:
 *
 *   - HTTP Basic header (`client_secret_basic`) — preferred
 *   - request body (`client_secret_post`) — accepted for compatibility
 *
 * We implement both. The client may use exactly one; using both is treated as
 * an error per RFC 6749 §2.3.
 */
export async function authenticateClient(c: Context): Promise<OAuthClient> {
  const auth = c.req.header("authorization");
  const form = await c.req.parseBody();

  let basicId: string | undefined;
  let basicSecret: string | undefined;
  if (auth?.toLowerCase().startsWith("basic ")) {
    const decoded = Buffer.from(auth.slice("basic ".length), "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    if (idx > 0) {
      basicId = decodeURIComponent(decoded.slice(0, idx));
      basicSecret = decodeURIComponent(decoded.slice(idx + 1));
    }
  }

  const formId = typeof form.client_id === "string" ? form.client_id : undefined;
  const formSecret = typeof form.client_secret === "string" ? form.client_secret : undefined;

  if (basicId && formId) {
    throw new OAuthError(
      "invalid_request",
      "client credentials must be provided either in the Authorization header or in the request body, not both",
    );
  }

  const clientId = basicId ?? formId;
  const clientSecret = basicSecret ?? formSecret;
  if (!clientId || !clientSecret) {
    throw new OAuthError("invalid_client", "client credentials missing", 401);
  }

  const client = findClient(clientId);
  if (!client || client.clientSecret !== clientSecret) {
    throw new OAuthError("invalid_client", "client authentication failed", 401);
  }

  return client;
}
