import { describe, it, expect } from "vitest";
import { decodeJwt } from "jose";

import { freshApp, makePkcePair, obtainAuthorizationCode } from "./helpers.js";

interface TokenSuccess {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
}

interface TokenError {
  error: string;
  error_description?: string;
}

async function callToken(
  app: ReturnType<typeof freshApp>,
  body: Record<string, string>,
): Promise<{ status: number; json: TokenSuccess | TokenError }> {
  const res = await app.fetch(
    new Request("http://localhost/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(body),
    }),
  );
  return { status: res.status, json: (await res.json()) as TokenSuccess | TokenError };
}

describe("/token authorization_code grant", () => {
  it("returns an access_token (RS256 JWT) and an id_token when openid is requested", async () => {
    const app = freshApp();
    const { verifier, challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, {
      codeChallenge: challenge,
      nonce: "n-0S6_WzA2Mj",
    });

    const { status, json } = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: verifier,
      client_id: "study-client",
      client_secret: "study-secret",
    });

    expect(status).toBe(200);
    const ok = json as TokenSuccess;
    expect(ok.token_type).toBe("Bearer");
    expect(ok.access_token).toBeTruthy();
    expect(ok.id_token).toBeTruthy();
    expect(ok.refresh_token).toBeTruthy(); // offline_access was requested

    const accessClaims = decodeJwt(ok.access_token);
    expect(accessClaims.iss).toBe("http://localhost:4000");
    expect(accessClaims.aud).toBe("resource-server");
    expect(typeof accessClaims.scope).toBe("string");

    const idClaims = decodeJwt(ok.id_token!);
    expect(idClaims.aud).toBe("study-client");
    expect(idClaims.nonce).toBe("n-0S6_WzA2Mj");
  });

  it("rejects PKCE verification failure with invalid_grant", async () => {
    const app = freshApp();
    const { challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });

    const { status, json } = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: "this-is-not-the-real-verifier",
      client_id: "study-client",
      client_secret: "study-secret",
    });

    expect(status).toBe(400);
    expect((json as TokenError).error).toBe("invalid_grant");
  });

  it("rejects an authorization code that has already been used", async () => {
    const app = freshApp();
    const { verifier, challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });

    // First exchange succeeds.
    const first = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: verifier,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    expect(first.status).toBe(200);

    // Second exchange of the same code must fail.
    const second = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: verifier,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    expect(second.status).toBe(400);
    expect((second.json as TokenError).error).toBe("invalid_grant");
  });

  it("requires correct client credentials", async () => {
    const app = freshApp();
    const { verifier, challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });

    const { status, json } = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: verifier,
      client_id: "study-client",
      client_secret: "wrong",
    });
    expect(status).toBe(401);
    expect((json as TokenError).error).toBe("invalid_client");
  });
});

describe("/token refresh_token grant", () => {
  it("rotates the refresh token and detects reuse", async () => {
    const app = freshApp();
    const { verifier, challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });

    const exchange = await callToken(app, {
      grant_type: "authorization_code",
      code,
      redirect_uri: "http://localhost:3000/api/auth/callback",
      code_verifier: verifier,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    const initial = exchange.json as TokenSuccess;
    const firstRefresh = initial.refresh_token!;

    // First refresh: success, returns new tokens.
    const r1 = await callToken(app, {
      grant_type: "refresh_token",
      refresh_token: firstRefresh,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    expect(r1.status).toBe(200);
    const rotated = r1.json as TokenSuccess;
    expect(rotated.refresh_token).toBeTruthy();
    expect(rotated.refresh_token).not.toBe(firstRefresh);

    // Second refresh with the same (now used) token must fail with invalid_grant.
    const r2 = await callToken(app, {
      grant_type: "refresh_token",
      refresh_token: firstRefresh,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    expect(r2.status).toBe(400);
    expect((r2.json as TokenError).error).toBe("invalid_grant");

    // The reuse should have revoked the entire family. The successor token,
    // even though it was valid before, is now also revoked.
    const r3 = await callToken(app, {
      grant_type: "refresh_token",
      refresh_token: rotated.refresh_token!,
      client_id: "study-client",
      client_secret: "study-secret",
    });
    expect(r3.status).toBe(400);
    expect((r3.json as TokenError).error).toBe("invalid_grant");
  });
});
