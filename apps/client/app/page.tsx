import Link from "next/link";
import { cookies } from "next/headers";

import { getSession, getSessionCookieName } from "@/lib/session";

/**
 * Home page. Renders different content depending on whether the user has a
 * valid OAuth session. Server Component → reads cookies directly.
 */
export default async function HomePage() {
  const cookieStore = await cookies();
  const cookieValue = cookieStore.get(getSessionCookieName())?.value;
  const session = getSession(cookieValue);
  const user = session?.data.user;

  return (
    <>
      <h1>OAuth2 Study Client</h1>
      <p className="muted">
        Sample Next.js client demonstrating the OAuth2 Authorization Code flow with PKCE,
        Refresh Token rotation and OpenID Connect.
      </p>

      {user ? (
        <>
          <h2>You are signed in</h2>
          <p>
            Hello, <strong>{user.name ?? user.preferred_username ?? user.sub}</strong>
            {user.email ? <> &lt;{user.email}&gt;</> : null}.
          </p>
          <div className="row">
            <Link className="button" href="/notes">
              Go to your notes
            </Link>
            <a className="button secondary" href="/api/auth/logout">
              Logout
            </a>
          </div>
        </>
      ) : (
        <>
          <h2>Sign in to continue</h2>
          <p className="muted">
            You will be redirected to the authorization server (<code>localhost:4000</code>) to
            log in and approve the requested scopes.
          </p>
          <a className="button" href="/api/auth/login">
            Sign in with auth-server
          </a>
        </>
      )}

      <h2>What this demo does</h2>
      <ul>
        <li>
          <code>/api/auth/login</code> generates state, nonce and PKCE pair, then redirects to
          <code>auth-server /authorize</code>.
        </li>
        <li>
          <code>/api/auth/callback</code> verifies <code>state</code>, exchanges the code at
          <code>/token</code> with the PKCE verifier, validates the <code>id_token</code> nonce,
          and stores tokens server-side.
        </li>
        <li>
          <code>/api/notes</code> proxies requests to the resource server, attaching the access
          token and auto-refreshing on 401.
        </li>
      </ul>
    </>
  );
}
