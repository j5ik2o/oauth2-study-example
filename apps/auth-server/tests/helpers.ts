import { createHash, randomBytes } from "node:crypto";
import type { Hono } from "hono";

import { createAuthServer } from "../src/index.js";
import { _resetAuthCodes } from "../src/store/authCodes.js";
import { _resetRefreshTokens } from "../src/store/refreshTokens.js";
import { _resetSessions } from "../src/store/sessions.js";
import { _resetConsents } from "../src/store/consents.js";
import { _resetAccessTokens } from "../src/store/accessTokens.js";

export function freshApp(): Hono {
  _resetAuthCodes();
  _resetRefreshTokens();
  _resetSessions();
  _resetConsents();
  _resetAccessTokens();
  return createAuthServer();
}

export function makePkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

/**
 * Extracts the value of a Set-Cookie header (returns the part before the
 * first `;`). For tests we expect at most one cookie per response.
 */
export function getSetCookie(res: Response): string | undefined {
  const header = res.headers.get("set-cookie");
  if (!header) return undefined;
  return header.split(";")[0];
}

/**
 * Drives the browser-side of the /authorize flow against the auth server in
 * a single helper. Returns the authorization code that the server would have
 * sent to the client's redirect_uri.
 */
export async function obtainAuthorizationCode(
  app: Hono,
  args: {
    clientId?: string;
    redirectUri?: string;
    scope?: string;
    state?: string;
    codeChallenge: string;
    nonce?: string;
    username?: string;
    password?: string;
  },
): Promise<string> {
  const clientId = args.clientId ?? "study-client";
  const redirectUri = args.redirectUri ?? "http://localhost:3000/api/auth/callback";
  const scope = args.scope ?? "openid profile notes:read notes:write offline_access";
  const state = args.state ?? "test-state";

  const authorizeQuery = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    state,
    code_challenge: args.codeChallenge,
    code_challenge_method: "S256",
  });
  if (args.nonce) authorizeQuery.set("nonce", args.nonce);

  // GET /authorize → expect HTML login page (no session yet)
  const loginPage = await app.fetch(
    new Request(`http://localhost/authorize?${authorizeQuery}`),
  );
  if (loginPage.status !== 200) {
    throw new Error(`expected login form, got ${loginPage.status}: ${await loginPage.text()}`);
  }

  // POST /authorize/login
  const loginBody = new URLSearchParams({
    username: args.username ?? "alice",
    password: args.password ?? "password",
    resume: authorizeQuery.toString(),
  });
  const loginResponse = await app.fetch(
    new Request("http://localhost/authorize/login", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: loginBody,
    }),
  );
  if (loginResponse.status !== 302) {
    throw new Error(`login expected 302, got ${loginResponse.status}`);
  }
  const cookie = getSetCookie(loginResponse);
  if (!cookie) throw new Error("login did not set a cookie");

  // GET /authorize again with the cookie → expect consent page
  const consentPage = await app.fetch(
    new Request(`http://localhost/authorize?${authorizeQuery}`, {
      headers: { cookie },
    }),
  );
  if (consentPage.status !== 200) {
    throw new Error(`expected consent form, got ${consentPage.status}`);
  }

  // POST /authorize/consent decision=allow
  const consentBody = new URLSearchParams({
    decision: "allow",
    resume: authorizeQuery.toString(),
  });
  const consentResponse = await app.fetch(
    new Request("http://localhost/authorize/consent", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie },
      body: consentBody,
    }),
  );
  if (consentResponse.status !== 302) {
    throw new Error(`consent expected 302, got ${consentResponse.status}`);
  }

  // GET /authorize again — now we should be redirected back to the client
  const finalRes = await app.fetch(
    new Request(`http://localhost/authorize?${authorizeQuery}`, {
      headers: { cookie },
    }),
  );
  if (finalRes.status !== 302) {
    throw new Error(`final authorize expected 302, got ${finalRes.status}`);
  }
  const location = finalRes.headers.get("location");
  if (!location) throw new Error("missing location on final redirect");
  const url = new URL(location);
  const code = url.searchParams.get("code");
  if (!code) throw new Error(`no code in redirect: ${location}`);
  return code;
}
