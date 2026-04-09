/**
 * Resource server configuration. The resource server only needs to know
 *
 *   - what port to listen on
 *   - which issuer to trust
 *   - which audience the tokens it accepts must contain
 *   - where to fetch the JWKS for signature verification
 */
export const config = {
  // 5001 by default — port 5000 is taken on macOS by AirPlay receiver.
  port: Number(process.env.RESOURCE_SERVER_PORT ?? 5001),
  issuer: process.env.ISSUER ?? "http://localhost:4000",
  audience: process.env.RESOURCE_SERVER_AUDIENCE ?? "resource-server",
  jwksUri:
    process.env.JWKS_URI ?? "http://localhost:4000/.well-known/jwks.json",
} as const;
