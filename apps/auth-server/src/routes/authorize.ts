import { Hono, type Context } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { z } from "zod";

import { config } from "../config.js";
import { type AuthorizeErrorCode } from "../lib/errors.js";
import { parseScope, scopeIsSubset } from "../lib/scopes.js";
import { findClient, isRedirectUriRegistered } from "../store/clients.js";
import { authenticateUser, findUserById } from "../store/users.js";
import {
  createLoginSession,
  destroyLoginSession,
  findLoginSession,
  getSessionCookieName,
} from "../store/sessions.js";
import { hasConsent, recordConsent } from "../store/consents.js";
import { issueAuthorizationCode } from "../store/authCodes.js";
import { renderLogin } from "../views/login.js";
import { renderConsent } from "../views/consent.js";
import { page, escapeHtml } from "../views/layout.js";

/**
 * Validated /authorize parameters. We force `response_type=code` and
 * `code_challenge_method=S256` because (a) those are the only flows we
 * support, and (b) anything else would be teaching outdated practices.
 */
const authorizeQuerySchema = z.object({
  response_type: z.literal("code"),
  client_id: z.string().min(1),
  redirect_uri: z.string().url(),
  scope: z.string().min(1),
  state: z.string().min(1),
  code_challenge: z.string().min(1),
  code_challenge_method: z.literal("S256"),
  nonce: z.string().optional(),
});

export const authorizeRouter = new Hono();

/**
 * Step 1: GET /authorize. Validates the request, makes sure the user is
 * logged in, makes sure they have consented, then issues an authorization
 * code and redirects the user-agent back to the client.
 */
authorizeRouter.get("/authorize", async (c) => {
  const url = new URL(c.req.url);
  const rawParams = Object.fromEntries(url.searchParams);
  const parseResult = authorizeQuerySchema.safeParse(rawParams);

  // Even before we can validate the rest, we have to know whether the
  // client_id and redirect_uri are *trustworthy*. RFC 6749 §3.1.2.4 says we
  // MUST NOT redirect to an unregistered URI, otherwise we become an open
  // redirector.
  const clientId = typeof rawParams.client_id === "string" ? rawParams.client_id : undefined;
  const redirectUri = typeof rawParams.redirect_uri === "string" ? rawParams.redirect_uri : undefined;

  if (!clientId) {
    return renderClientError(c, "invalid_request", "client_id is required");
  }
  const client = findClient(clientId);
  if (!client) {
    return renderClientError(c, "invalid_request", "unknown client_id");
  }
  if (!redirectUri || !isRedirectUriRegistered(client, redirectUri)) {
    return renderClientError(c, "invalid_request", "redirect_uri does not match a registered value");
  }

  // From here on we have a trusted redirect_uri, so we send OAuth2 errors
  // back as redirects.
  if (!parseResult.success) {
    const issue = parseResult.error.issues[0];
    return errorRedirect(c, redirectUri, rawParams.state, "invalid_request", issue?.message ?? "invalid request");
  }
  const params = parseResult.data;

  // Scope validation
  const requested = parseScope(params.scope);
  if (!scopeIsSubset(requested, client.allowedScopes)) {
    return errorRedirect(c, redirectUri, params.state, "invalid_scope", "scope not allowed");
  }

  // Login check
  const sessionId = getCookie(c, getSessionCookieName());
  const session = findLoginSession(sessionId);
  if (!session) {
    return c.html(renderLogin({ resumeQuery: url.search.replace(/^\?/, "") }));
  }
  const user = findUserById(session.userId);
  if (!user) {
    destroyLoginSession(sessionId);
    return c.html(renderLogin({ resumeQuery: url.search.replace(/^\?/, "") }));
  }

  // Consent check
  if (!config.autoConsent && !hasConsent(user.id, client.clientId, requested)) {
    return c.html(
      renderConsent({
        resumeQuery: url.search.replace(/^\?/, ""),
        username: user.username,
        clientName: client.name,
        scopes: requested,
      }),
    );
  }

  if (config.autoConsent) {
    recordConsent(user.id, client.clientId, requested);
  }

  // Issue authorization code and redirect back to the client.
  const code = issueAuthorizationCode({
    clientId: client.clientId,
    redirectUri,
    userId: user.id,
    scope: requested.join(" "),
    codeChallenge: params.code_challenge,
    nonce: params.nonce,
  });

  const target = new URL(redirectUri);
  target.searchParams.set("code", code.code);
  target.searchParams.set("state", params.state);
  return c.redirect(target.toString(), 302);
});

/**
 * Step 2: POST /authorize/login. The user submitted the login form. On
 * success we set a session cookie and redirect them back to /authorize so the
 * GET handler can resume the flow.
 */
authorizeRouter.post("/authorize/login", async (c) => {
  const form = await c.req.formData();
  const username = String(form.get("username") ?? "");
  const password = String(form.get("password") ?? "");
  const resume = String(form.get("resume") ?? "");

  const user = authenticateUser(username, password);
  if (!user) {
    return c.html(
      renderLogin({ resumeQuery: resume, error: "Invalid username or password" }),
      401,
    );
  }

  const session = createLoginSession(user.id);
  setCookie(c, getSessionCookieName(), session.id, {
    httpOnly: true,
    sameSite: "Lax",
    path: "/",
    maxAge: config.loginSessionTtlSeconds,
  });

  return c.redirect(`/authorize?${resume}`, 302);
});

/**
 * Step 3: POST /authorize/consent. The user accepted (or denied) the consent
 * dialog. On accept we record the consent and bounce back to /authorize. On
 * deny we redirect to the client with `error=access_denied`.
 */
authorizeRouter.post("/authorize/consent", async (c) => {
  const form = await c.req.formData();
  const decision = String(form.get("decision") ?? "");
  const resume = String(form.get("resume") ?? "");

  // Re-parse the resumed query so we know who to record consent for.
  const params = new URLSearchParams(resume);
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const state = params.get("state") ?? "";
  const scope = params.get("scope") ?? "";

  const sessionId = getCookie(c, getSessionCookieName());
  const session = findLoginSession(sessionId);
  if (!session) {
    return c.redirect(`/authorize?${resume}`, 302);
  }

  if (decision !== "allow") {
    return errorRedirect(c, redirectUri, state, "access_denied", "user denied consent");
  }

  recordConsent(session.userId, clientId, parseScope(scope));
  return c.redirect(`/authorize?${resume}`, 302);
});

/**
 * Renders an error directly to the user-agent (no redirect). Used when the
 * client_id / redirect_uri are invalid and we therefore have nowhere safe to
 * redirect to.
 */
function renderClientError(
  c: Context,
  code: AuthorizeErrorCode,
  description: string,
): Response {
  return c.html(
    page(
      "Authorization error",
      `
        <h1>Authorization error</h1>
        <p class="error"><strong>${escapeHtml(code)}</strong>: ${escapeHtml(description)}</p>
        <p class="muted">No redirect was performed because the request did not include a valid client_id and redirect_uri.</p>
      `,
    ),
    400,
  );
}

function errorRedirect(
  c: Context,
  redirectUri: string,
  state: string | undefined | null,
  code: AuthorizeErrorCode,
  description: string,
): Response {
  const url = new URL(redirectUri);
  url.searchParams.set("error", code);
  url.searchParams.set("error_description", description);
  if (state) url.searchParams.set("state", state);
  return c.redirect(url.toString(), 302);
}

