import { Hono } from "hono";

import { config } from "../config.js";

/**
 * RFC 8414 / OpenID Connect Discovery 1.0.
 *
 * Lets clients (including the Next.js sample client) discover all the URLs and
 * capabilities of the auth server with a single GET. We're hand-crafting the
 * minimum set of fields a typical client cares about.
 */
export const discoveryRouter = new Hono();

discoveryRouter.get("/.well-known/openid-configuration", (c) => {
  const issuer = config.issuer;
  return c.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/revoke`,
    introspection_endpoint: `${issuer}/introspect`,

    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: [
      "openid",
      "profile",
      "email",
      "offline_access",
      "notes:read",
      "notes:write",
    ],
    claims_supported: ["sub", "iss", "aud", "exp", "iat", "name", "email", "nonce"],
  });
});
