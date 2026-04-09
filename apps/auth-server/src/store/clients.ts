/**
 * Static client registration. In a real OAuth2 server this would live in a
 * database (or be created on the fly via Dynamic Client Registration).
 */

export interface OAuthClient {
  clientId: string;
  clientSecret: string;
  name: string;
  redirectUris: readonly string[];
  /** Scopes that this client is *allowed* to request. */
  allowedScopes: readonly string[];
  /** RFC 7636 §4.4.1: enforce PKCE for this client. */
  requirePkce: boolean;
}

const clients: OAuthClient[] = [
  {
    clientId: "study-client",
    clientSecret: "study-secret",
    name: "OAuth2 Study Client",
    redirectUris: ["http://localhost:3000/api/auth/callback"],
    allowedScopes: [
      "openid",
      "profile",
      "email",
      "offline_access",
      "notes:read",
      "notes:write",
    ],
    requirePkce: true,
  },
];

export function findClient(clientId: string): OAuthClient | undefined {
  return clients.find((c) => c.clientId === clientId);
}

/**
 * RFC 6749 §3.1.2.4 — redirect_uri MUST match exactly (no path/query rewrites,
 * no scheme upgrades). The whole point of pre-registration is foiling open
 * redirect / token leak attacks, so we deliberately do not normalize.
 */
export function isRedirectUriRegistered(client: OAuthClient, redirectUri: string): boolean {
  return client.redirectUris.includes(redirectUri);
}
