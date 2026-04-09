import { describe, it, expect } from "vitest";

import { freshApp, makePkcePair, obtainAuthorizationCode } from "./helpers.js";

describe("/authorize", () => {
  it("rejects an unknown client_id directly (no redirect)", async () => {
    const app = freshApp();
    const res = await app.fetch(
      new Request(
        "http://localhost/authorize?response_type=code&client_id=unknown&redirect_uri=http://localhost:3000/cb&scope=openid&state=s&code_challenge=cc&code_challenge_method=S256",
      ),
    );
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("rejects a non-registered redirect_uri directly", async () => {
    const app = freshApp();
    const res = await app.fetch(
      new Request(
        "http://localhost/authorize?response_type=code&client_id=study-client&redirect_uri=https://evil.example/cb&scope=openid&state=s&code_challenge=cc&code_challenge_method=S256",
      ),
    );
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("redirects an invalid scope to the registered redirect_uri with error=invalid_scope", async () => {
    const app = freshApp();
    const res = await app.fetch(
      new Request(
        "http://localhost/authorize?response_type=code&client_id=study-client&redirect_uri=http://localhost:3000/api/auth/callback&scope=admin:everything&state=xyz&code_challenge=cc&code_challenge_method=S256",
      ),
    );
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get("location")!);
    expect(location.origin + location.pathname).toBe(
      "http://localhost:3000/api/auth/callback",
    );
    expect(location.searchParams.get("error")).toBe("invalid_scope");
    expect(location.searchParams.get("state")).toBe("xyz");
  });

  it("issues an authorization code after login + consent", async () => {
    const app = freshApp();
    const { challenge } = makePkcePair();
    const code = await obtainAuthorizationCode(app, { codeChallenge: challenge });
    expect(code.length).toBeGreaterThan(0);
  });
});
