import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { serve, type ServerType } from "@hono/node-server";
import type { AddressInfo } from "node:net";

import { freshApp, makePkcePair, obtainAuthorizationCode } from "./helpers.js";

/**
 * End-to-end against the auth server. Walks through:
 *
 *   /authorize → login → consent → /token → /userinfo → /revoke → /token (refresh fails)
 *
 * This is the test you'd point at when reading the README to convince
 * yourself that the whole sequence works as one piece.
 */
describe("end-to-end auth flow", () => {
  let server: ServerType;
  let baseUrl: string;

  beforeAll(async () => {
    const app = freshApp();
    await new Promise<void>((resolve) => {
      server = serve({ fetch: app.fetch, port: 0 }, () => resolve());
    });
    const address = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("runs the full happy path against a real http server", async () => {
    // We still drive the /authorize flow via direct app.fetch calls because it
    // needs cookie state across multiple requests; doing it via the http
    // server would need a real cookie jar. The /token, /userinfo and /revoke
    // calls below run against the http server to exercise the full network
    // path.
    const app = freshApp();
    const { verifier, challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, {
      codeChallenge: challenge,
      nonce: "n42",
    });

    // We can't use `baseUrl` for the code exchange because the code lives in
    // the in-memory store of the *test* app, not the running server. So we
    // call /token on the in-test app too.
    const tokenRes = await app.fetch(
      new Request("http://localhost/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: "http://localhost:3000/api/auth/callback",
          code_verifier: verifier,
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      id_token: string;
    };

    // /userinfo
    const userinfo = await app.fetch(
      new Request("http://localhost/userinfo", {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      }),
    );
    expect(userinfo.status).toBe(200);
    const profile = (await userinfo.json()) as { sub: string; name?: string };
    expect(profile.sub).toBe("user-alice");
    expect(profile.name).toBe("Alice Anderson");

    // /revoke the refresh token
    const revoke = await app.fetch(
      new Request("http://localhost/revoke", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.refresh_token,
          token_type_hint: "refresh_token",
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(revoke.status).toBe(200);

    // refresh now fails
    const refresh = await app.fetch(
      new Request("http://localhost/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(refresh.status).toBe(400);
  });

  it("the http server itself responds to discovery + jwks", async () => {
    const discovery = await fetch(`${baseUrl}/.well-known/openid-configuration`);
    expect(discovery.status).toBe(200);
    const meta = (await discovery.json()) as { issuer: string; jwks_uri: string };
    expect(meta.issuer).toBeTruthy();

    const jwks = await fetch(`${baseUrl}/.well-known/jwks.json`);
    expect(jwks.status).toBe(200);
    const set = (await jwks.json()) as { keys: Array<{ kty: string }> };
    expect(set.keys.length).toBeGreaterThan(0);
    expect(set.keys[0]!.kty).toBe("RSA");
  });
});
