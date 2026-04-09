import { config } from "./config.js";
import { refreshTokens } from "./oauth.js";
import type { OAuthTokens } from "./session.js";

/**
 * Calls the resource server with the user's access token, automatically
 * refreshing it once if the resource server returns 401.
 *
 * Returns the raw `Response` so the caller can decide how to forward it.
 */
export async function callResourceServer(
  tokens: OAuthTokens,
  init: { method: string; path: string; body?: string },
): Promise<{ response: Response; tokens: OAuthTokens }> {
  const url = new URL(init.path, config.resourceServerUrl);
  const headers: Record<string, string> = {
    authorization: `Bearer ${tokens.accessToken}`,
  };
  if (init.body !== undefined) headers["content-type"] = "application/json";

  let response = await fetch(url, { method: init.method, headers, body: init.body });

  if (response.status === 401 && tokens.refreshToken) {
    // Try once to refresh and replay.
    const refreshed = await refreshTokens(tokens.refreshToken);
    const replayHeaders: Record<string, string> = {
      authorization: `Bearer ${refreshed.accessToken}`,
    };
    if (init.body !== undefined) replayHeaders["content-type"] = "application/json";
    response = await fetch(url, {
      method: init.method,
      headers: replayHeaders,
      body: init.body,
    });
    return { response, tokens: refreshed };
  }

  return { response, tokens };
}
