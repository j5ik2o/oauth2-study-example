/**
 * RFC 6749 §5.2 / §4.1.2.1 — standard OAuth2 error codes.
 *
 * The trick to handling errors correctly is knowing whether the error should
 * be returned to the *user-agent* via a redirect (so the client can handle it)
 * or to the *client* directly. The rule is:
 *
 *   - If the redirect_uri or client_id is invalid → respond directly (don't
 *     redirect anywhere — that would create an open redirect).
 *   - Otherwise → redirect to redirect_uri with `error` and `state`.
 */

export type AuthorizeErrorCode =
  | "invalid_request"
  | "unauthorized_client"
  | "access_denied"
  | "unsupported_response_type"
  | "invalid_scope"
  | "server_error"
  | "temporarily_unavailable";

export type TokenErrorCode =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "invalid_scope";

export class OAuthError extends Error {
  constructor(
    public readonly code: AuthorizeErrorCode | TokenErrorCode,
    public readonly description: string,
    public readonly status = 400,
  ) {
    super(`${code}: ${description}`);
  }

  toJSON() {
    return { error: this.code, error_description: this.description };
  }
}
