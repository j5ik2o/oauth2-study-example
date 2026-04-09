import { describe, it, expect } from "vitest";

import { freshApp, makePkcePair, obtainAuthorizationCode } from "./helpers.js";

interface TokenSuccess {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
}

async function getTokens(app: ReturnType<typeof freshApp>) {
  const { verifier, challenge } = makePkcePair();
  const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });
  const res = await app.fetch(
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
  return (await res.json()) as TokenSuccess;
}

describe("/revoke and /introspect", () => {
  it("introspect reports active=true for a fresh access token", async () => {
    const app = freshApp();
    const tokens = await getTokens(app);

    const res = await app.fetch(
      new Request("http://localhost/introspect", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.access_token,
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { active: boolean; scope?: string };
    expect(body.active).toBe(true);
    expect(body.scope).toContain("notes:read");
  });

  it("revoke + introspect: access token becomes inactive", async () => {
    const app = freshApp();
    const tokens = await getTokens(app);

    const revoke = await app.fetch(
      new Request("http://localhost/revoke", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.access_token,
          token_type_hint: "access_token",
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(revoke.status).toBe(200);

    const introspect = await app.fetch(
      new Request("http://localhost/introspect", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.access_token,
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    const body = (await introspect.json()) as { active: boolean };
    expect(body.active).toBe(false);
  });

  it("revoke + refresh: refresh token can no longer be used", async () => {
    const app = freshApp();
    const tokens = await getTokens(app);

    await app.fetch(
      new Request("http://localhost/revoke", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.refresh_token!,
          token_type_hint: "refresh_token",
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );

    const refresh = await app.fetch(
      new Request("http://localhost/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token!,
          client_id: "study-client",
          client_secret: "study-secret",
        }),
      }),
    );
    expect(refresh.status).toBe(400);
  });
});
