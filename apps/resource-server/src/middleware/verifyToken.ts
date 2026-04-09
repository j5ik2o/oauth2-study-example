import type { Context, MiddlewareHandler } from "hono";

import {
  defaultVerifier,
  type AccessTokenClaims,
  type AccessTokenVerifier,
} from "../lib/jwks.js";

declare module "hono" {
  interface ContextVariableMap {
    /** Verified access-token claims, attached by `requireAuth`. */
    accessToken: AccessTokenClaims;
  }
}

/**
 * Hono middleware that requires a valid Bearer token in the Authorization
 * header. The verified claims are attached to `c.var.accessToken`.
 *
 * The verifier is injected so tests can construct a middleware that uses an
 * isolated JWKS instance / issuer / audience.
 */
export function buildRequireAuth(verifier: AccessTokenVerifier = defaultVerifier): MiddlewareHandler {
  return async (c, next) => {
    const auth = c.req.header("authorization") ?? "";
    if (!auth.toLowerCase().startsWith("bearer ")) {
      return unauthorized(c, "missing Bearer token");
    }
    const token = auth.slice("bearer ".length).trim();
    if (!token) {
      return unauthorized(c, "empty Bearer token");
    }

    try {
      const claims = await verifier(token);
      c.set("accessToken", claims);
    } catch (err) {
      return unauthorized(c, err instanceof Error ? err.message : "invalid token");
    }

    await next();
    return;
  };
}

/**
 * Composable middleware factory: returns a middleware that ensures the access
 * token has the required scope.
 */
export function requireScope(required: string): MiddlewareHandler {
  return async (c, next) => {
    const claims = c.get("accessToken");
    if (!claims) {
      return unauthorized(c, "access token missing");
    }
    const scopes = typeof claims.scope === "string" ? claims.scope.split(/\s+/) : [];
    if (!scopes.includes(required)) {
      return forbidden(c, `scope '${required}' is required`);
    }
    await next();
  };
}

function unauthorized(c: Context, description: string): Response {
  return c.json(
    { error: "invalid_token", error_description: description },
    401,
    {
      "WWW-Authenticate": `Bearer error="invalid_token", error_description="${escape(description)}"`,
    },
  );
}

function forbidden(c: Context, description: string): Response {
  return c.json(
    { error: "insufficient_scope", error_description: description },
    403,
    {
      "WWW-Authenticate": `Bearer error="insufficient_scope", error_description="${escape(description)}"`,
    },
  );
}

function escape(s: string): string {
  return s.replace(/"/g, "'");
}
