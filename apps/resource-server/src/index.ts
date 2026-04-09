import { serve } from "@hono/node-server";
import { Hono } from "hono";

import { config } from "./config.js";
import { createAccessTokenVerifier, type AccessTokenVerifier } from "./lib/jwks.js";
import { createNotesRouter } from "./routes/notes.js";

export interface ResourceServerOptions {
  verifier?: AccessTokenVerifier;
}

export function createResourceServer(opts: ResourceServerOptions = {}): Hono {
  const app = new Hono();
  app.get("/", (c) => c.text("oauth2-study resource-server"));
  app.route("/api", createNotesRouter(opts.verifier));
  return app;
}

const isEntrypoint = import.meta.url === `file://${process.argv[1]}`;
if (isEntrypoint) {
  const app = createResourceServer({
    verifier: createAccessTokenVerifier({
      jwksUri: config.jwksUri,
      issuer: config.issuer,
      audience: config.audience,
    }),
  });
  serve({ fetch: app.fetch, port: config.port }, (info) => {
    console.log(`resource-server listening on http://localhost:${info.port}`);
    console.log(`  trusted issuer: ${config.issuer}`);
    console.log(`  jwks uri:       ${config.jwksUri}`);
  });
}
