/**
 * Tiny HTML escaping helper. We render server-side HTML for the login and
 * consent pages without bringing in a templating engine, so we need a safe
 * way to interpolate user-controlled data.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapeHtml(title)} – auth-server</title>
    <style>
      body { font-family: -apple-system, system-ui, sans-serif; max-width: 32rem; margin: 4rem auto; padding: 0 1rem; color: #1f2937; }
      h1 { font-size: 1.5rem; margin-bottom: 1rem; }
      label { display: block; margin: 0.75rem 0 0.25rem; font-weight: 500; }
      input[type="text"], input[type="password"] { width: 100%; padding: 0.5rem; border: 1px solid #d1d5db; border-radius: 0.375rem; box-sizing: border-box; }
      button { margin-top: 1rem; padding: 0.5rem 1rem; border: none; border-radius: 0.375rem; background: #2563eb; color: white; font-weight: 600; cursor: pointer; }
      button.secondary { background: #6b7280; }
      .scopes { background: #f3f4f6; border: 1px solid #e5e7eb; border-radius: 0.375rem; padding: 0.75rem 1rem; }
      .scopes li { margin: 0.25rem 0; }
      .error { background: #fee2e2; border: 1px solid #fecaca; color: #991b1b; padding: 0.5rem 0.75rem; border-radius: 0.375rem; }
      .muted { color: #6b7280; font-size: 0.875rem; }
    </style>
  </head>
  <body>
    ${body}
  </body>
</html>`;
}
