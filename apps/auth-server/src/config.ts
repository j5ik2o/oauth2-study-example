/**
 * Static configuration for the authorization server.
 *
 * In a real deployment everything here would come from a database, secret
 * manager, etc. For this study sample, the config is just hard-coded so the
 * whole thing is easy to read top-to-bottom.
 */

export const config = {
  port: Number(process.env.AUTH_SERVER_PORT ?? 4000),
  issuer: process.env.AUTH_SERVER_ISSUER ?? "http://localhost:4000",
  /**
   * When `true`, the consent screen is automatically approved (useful for
   * automated tests). The user still has to log in.
   */
  autoConsent: process.env.AUTH_SERVER_AUTO_CONSENT === "true",

  accessTokenTtlSeconds: 10 * 60, // 10 minutes
  idTokenTtlSeconds: 10 * 60,
  refreshTokenTtlSeconds: 60 * 60, // 1 hour
  authorizationCodeTtlSeconds: 60, // 1 minute
  loginSessionTtlSeconds: 60 * 60 * 8, // 8 hours

  /**
   * RFC 8414: aud claim that the resource server expects.
   * (We pin a single audience because the sample only has one resource server.)
   */
  resourceServerAudience: "resource-server",
} as const;

export type AppConfig = typeof config;
