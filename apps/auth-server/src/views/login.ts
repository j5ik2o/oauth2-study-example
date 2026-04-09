import { escapeHtml, page } from "./layout.js";

export interface LoginViewProps {
  /** The original /authorize query string we want to resume after login. */
  resumeQuery: string;
  /** Optional error to show ("invalid credentials"). */
  error?: string;
}

export function renderLogin(props: LoginViewProps): string {
  const errorBlock = props.error
    ? `<p class="error">${escapeHtml(props.error)}</p>`
    : "";

  return page(
    "Sign in",
    `
      <h1>Sign in</h1>
      <p class="muted">This is the authorization server's login page.<br />Use one of the demo accounts:<br /><code>alice / password</code> or <code>bob / password</code>.</p>
      ${errorBlock}
      <form method="post" action="/authorize/login">
        <input type="hidden" name="resume" value="${escapeHtml(props.resumeQuery)}" />
        <label for="username">Username</label>
        <input type="text" id="username" name="username" autocomplete="username" required />
        <label for="password">Password</label>
        <input type="password" id="password" name="password" autocomplete="current-password" required />
        <button type="submit">Sign in</button>
      </form>
    `,
  );
}
