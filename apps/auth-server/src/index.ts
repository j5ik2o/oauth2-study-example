import { serve } from "@hono/node-server";
import { Hono } from "hono";

import { config } from "./config.js";
import { discoveryRouter } from "./routes/discovery.js";
import { jwksRouter } from "./routes/jwks.js";
import { authorizeRouter } from "./routes/authorize.js";
import { tokenRouter } from "./routes/token.js";
import { userinfoRouter } from "./routes/userinfo.js";
import { revokeRouter } from "./routes/revoke.js";
import { introspectRouter } from "./routes/introspect.js";

export function createAuthServer(): Hono {
  const app = new Hono();

  app.get("/", (c) => c.text("oauth2-study auth-server"));

  app.route("/", discoveryRouter);
  app.route("/", jwksRouter);
  app.route("/", authorizeRouter);
  app.route("/", tokenRouter);
  app.route("/", userinfoRouter);
  app.route("/", revokeRouter);
  app.route("/", introspectRouter);

  return app;
}

// Only start a server when invoked directly (not when imported by tests).
const isEntrypoint = import.meta.url === `file://${process.argv[1]}`;
if (isEntrypoint) {
  const app = createAuthServer();
  serve({ fetch: app.fetch, port: config.port }, (info) => {
    console.log(`auth-server listening on http://localhost:${info.port}`);
    console.log(`  discovery: ${config.issuer}/.well-known/openid-configuration`);
    console.log(`  jwks:      ${config.issuer}/.well-known/jwks.json`);
  });
}
