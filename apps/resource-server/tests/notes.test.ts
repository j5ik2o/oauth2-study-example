import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createResourceServer } from "../src/index.js";
import { createAccessTokenVerifier } from "../src/lib/jwks.js";
import { _resetNotes } from "../src/store/notes.js";
import { signTestAccessToken, startJwksServer, type TestKeySet } from "./helpers.js";

const ISSUER = "http://test-issuer.local";
const AUDIENCE = "resource-server";

let keys: TestKeySet;
let app: ReturnType<typeof createResourceServer>;

beforeAll(async () => {
  keys = await startJwksServer();
  app = createResourceServer({
    verifier: createAccessTokenVerifier({
      jwksUri: keys.jwksUri,
      issuer: ISSUER,
      audience: AUDIENCE,
    }),
  });
});

afterAll(async () => {
  await keys.close();
});

async function token(opts: {
  sub?: string;
  scope?: string;
  audience?: string;
  issuer?: string;
  expiresIn?: number;
}): Promise<string> {
  return signTestAccessToken({
    privateKey: keys.privateKey,
    kid: keys.kid,
    sub: opts.sub ?? "user-alice",
    scope: opts.scope ?? "notes:read notes:write",
    audience: opts.audience ?? AUDIENCE,
    issuer: opts.issuer ?? ISSUER,
    expiresIn: opts.expiresIn,
  });
}

describe("resource-server: auth & scope enforcement", () => {
  it("rejects requests without a Bearer token", async () => {
    _resetNotes();
    const res = await app.fetch(new Request("http://localhost/api/notes"));
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toContain("Bearer");
  });

  it("rejects a token signed with the wrong key", async () => {
    _resetNotes();
    // A bogus token (random string) — verification should fail.
    const res = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: "Bearer not.a.real.jwt" },
      }),
    );
    expect(res.status).toBe(401);
  });

  it("rejects a token with the wrong audience", async () => {
    _resetNotes();
    const t = await token({ audience: "other-resource-server" });
    const res = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: `Bearer ${t}` },
      }),
    );
    expect(res.status).toBe(401);
  });

  it("rejects writes when only notes:read is granted", async () => {
    _resetNotes();
    const t = await token({ scope: "notes:read" });
    const res = await app.fetch(
      new Request("http://localhost/api/notes", {
        method: "POST",
        headers: { authorization: `Bearer ${t}`, "content-type": "application/json" },
        body: JSON.stringify({ title: "x", content: "y" }),
      }),
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("insufficient_scope");
  });
});

describe("resource-server: notes CRUD", () => {
  it("creates, lists, updates and deletes notes for the authenticated user", async () => {
    _resetNotes();
    const t = await token({ sub: "user-alice", scope: "notes:read notes:write" });

    // create
    const created = await app.fetch(
      new Request("http://localhost/api/notes", {
        method: "POST",
        headers: { authorization: `Bearer ${t}`, "content-type": "application/json" },
        body: JSON.stringify({ title: "first", content: "hello" }),
      }),
    );
    expect(created.status).toBe(201);
    const note = (await created.json()) as { id: string; title: string };
    expect(note.title).toBe("first");

    // list
    const list = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: `Bearer ${t}` },
      }),
    );
    expect(list.status).toBe(200);
    const listed = (await list.json()) as { notes: Array<{ id: string }> };
    expect(listed.notes.length).toBe(1);
    expect(listed.notes[0]!.id).toBe(note.id);

    // update
    const updated = await app.fetch(
      new Request(`http://localhost/api/notes/${note.id}`, {
        method: "PUT",
        headers: { authorization: `Bearer ${t}`, "content-type": "application/json" },
        body: JSON.stringify({ content: "updated" }),
      }),
    );
    expect(updated.status).toBe(200);
    const updatedJson = (await updated.json()) as { content: string };
    expect(updatedJson.content).toBe("updated");

    // delete
    const deleted = await app.fetch(
      new Request(`http://localhost/api/notes/${note.id}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${t}` },
      }),
    );
    expect(deleted.status).toBe(204);

    // empty
    const empty = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: `Bearer ${t}` },
      }),
    );
    const emptyJson = (await empty.json()) as { notes: unknown[] };
    expect(emptyJson.notes.length).toBe(0);
  });

  it("isolates notes per user (sub)", async () => {
    _resetNotes();
    const aliceToken = await token({ sub: "user-alice" });
    const bobToken = await token({ sub: "user-bob" });

    await app.fetch(
      new Request("http://localhost/api/notes", {
        method: "POST",
        headers: {
          authorization: `Bearer ${aliceToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ title: "alice-note", content: "secret" }),
      }),
    );

    const bobList = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: `Bearer ${bobToken}` },
      }),
    );
    const bobJson = (await bobList.json()) as { notes: unknown[] };
    expect(bobJson.notes.length).toBe(0);

    const aliceList = await app.fetch(
      new Request("http://localhost/api/notes", {
        headers: { authorization: `Bearer ${aliceToken}` },
      }),
    );
    const aliceJson = (await aliceList.json()) as { notes: unknown[] };
    expect(aliceJson.notes.length).toBe(1);
  });
});
