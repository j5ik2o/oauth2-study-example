import { config } from "./config.js";
import type { OAuthTokens, UserInfo } from "./session.js";

/**
 * Builds the URL we redirect the browser to in order to start the OAuth flow.
 *
 * Note: we deliberately do not use any OAuth helper library here — the
 * point of the sample is to construct this URL by hand so the structure is
 * obvious. Every parameter corresponds to RFC 6749 §4.1.1 (with PKCE
 * extensions from RFC 7636).
 */
export function buildAuthorizationUrl(args: {
  state: string;
  nonce: string;
  codeChallenge: string;
}): string {
  const url = new URL("/authorize", config.authServerUrl);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", config.redirectUri);
  url.searchParams.set("scope", config.scopes.join(" "));
  url.searchParams.set("state", args.state);
  url.searchParams.set("nonce", args.nonce);
  url.searchParams.set("code_challenge", args.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
  refresh_token?: string;
  id_token?: string;
}

/**
 * Exchanges the authorization code for tokens. Uses `client_secret_post`
 * (credentials in the body) for readability — `client_secret_basic` would
 * also work.
 */
export async function exchangeCodeForTokens(args: {
  code: string;
  codeVerifier: string;
}): Promise<OAuthTokens> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: args.code,
    redirect_uri: config.redirectUri,
    code_verifier: args.codeVerifier,
    client_id: config.clientId,
    client_secret: config.clientSecret,
  });

  const res = await fetch(new URL("/token", config.authServerUrl), {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`token exchange failed (${res.status}): ${text}`);
  }
  const json = (await res.json()) as TokenResponse;
  return tokenResponseToTokens(json);
}

export async function refreshTokens(refreshToken: string): Promise<OAuthTokens> {
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    client_id: config.clientId,
    client_secret: config.clientSecret,
  });
  const res = await fetch(new URL("/token", config.authServerUrl), {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`refresh failed (${res.status}): ${text}`);
  }
  const json = (await res.json()) as TokenResponse;
  return tokenResponseToTokens(json);
}

function tokenResponseToTokens(json: TokenResponse): OAuthTokens {
  return {
    accessToken: json.access_token,
    accessTokenExpiresAt: Math.floor(Date.now() / 1000) + json.expires_in,
    refreshToken: json.refresh_token,
    idToken: json.id_token,
    scope: json.scope,
  };
}

export async function fetchUserInfo(accessToken: string): Promise<UserInfo> {
  const res = await fetch(new URL("/userinfo", config.authServerUrl), {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`userinfo failed (${res.status})`);
  }
  return (await res.json()) as UserInfo;
}

export async function revokeToken(token: string, hint: "access_token" | "refresh_token"): Promise<void> {
  const body = new URLSearchParams({
    token,
    token_type_hint: hint,
    client_id: config.clientId,
    client_secret: config.clientSecret,
  });
  await fetch(new URL("/revoke", config.authServerUrl), {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
}

/**
 * Decodes a JWT payload without verifying the signature. We use this only on
 * `id_token` to read the `nonce` for replay protection — the actual trust
 * comes from the fact that we just received it over a TLS-protected channel
 * from the auth server we authenticated against. (For real-world code you
 * should still verify with the JWKS.)
 */
export function decodeJwtPayload<T = Record<string, unknown>>(jwt: string): T {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("not a JWT");
  const payload = parts[1]!;
  const json = Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
  return JSON.parse(json) as T;
}
