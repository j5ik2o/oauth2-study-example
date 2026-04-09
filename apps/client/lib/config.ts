/**
 * Static configuration for the Next.js OAuth2 client.
 *
 * In a real Next.js app these would all be environment variables. For the
 * study sample we provide reasonable defaults so it just works after `pnpm
 * install`.
 */
export const config = {
  appUrl: process.env.APP_URL ?? "http://localhost:3000",
  authServerUrl: process.env.AUTH_SERVER_URL ?? "http://localhost:4000",
  resourceServerUrl: process.env.RESOURCE_SERVER_URL ?? "http://localhost:5001",

  clientId: process.env.OAUTH_CLIENT_ID ?? "study-client",
  clientSecret: process.env.OAUTH_CLIENT_SECRET ?? "study-secret",
  redirectUri:
    process.env.OAUTH_REDIRECT_URI ?? "http://localhost:3000/api/auth/callback",
  scopes: (
    process.env.OAUTH_SCOPES ??
    "openid profile email notes:read notes:write offline_access"
  )
    .split(/\s+/)
    .filter(Boolean),

  /**
   * HMAC secret used to sign the session cookie. The cookie only carries an
   * opaque session id; the actual tokens live in a server-side Map.
   */
  sessionSecret:
    process.env.SESSION_SECRET ??
    "dev-session-secret-please-change-me-32bytes",
} as const;
