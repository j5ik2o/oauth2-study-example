import { escapeHtml, page } from "./layout.js";

export interface ConsentViewProps {
  resumeQuery: string;
  username: string;
  clientName: string;
  scopes: string[];
}

const SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: "Confirm your identity",
  profile: "See your profile name",
  email: "See your email address",
  offline_access: "Stay signed in (refresh tokens)",
  "notes:read": "Read your notes",
  "notes:write": "Create, update and delete your notes",
};

export function renderConsent(props: ConsentViewProps): string {
  const items = props.scopes
    .map(
      (s) =>
        `<li><strong>${escapeHtml(s)}</strong> — ${escapeHtml(SCOPE_DESCRIPTIONS[s] ?? s)}</li>`,
    )
    .join("");

  return page(
    "Authorize",
    `
      <h1>Authorize ${escapeHtml(props.clientName)}</h1>
      <p class="muted">Signed in as <strong>${escapeHtml(props.username)}</strong>. The application is requesting the following scopes:</p>
      <ul class="scopes">${items}</ul>
      <form method="post" action="/authorize/consent">
        <input type="hidden" name="resume" value="${escapeHtml(props.resumeQuery)}" />
        <button type="submit" name="decision" value="allow">Allow</button>
        <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
      </form>
    `,
  );
}
