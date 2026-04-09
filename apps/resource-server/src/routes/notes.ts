import { Hono } from "hono";
import { z } from "zod";

import {
  buildRequireAuth,
  requireScope,
} from "../middleware/verifyToken.js";
import type { AccessTokenVerifier } from "../lib/jwks.js";
import {
  createNote,
  deleteNote,
  getNote,
  listNotes,
  updateNote,
} from "../store/notes.js";

const noteInputSchema = z.object({
  title: z.string().min(1).max(200),
  content: z.string().max(5000).default(""),
});

const notePatchSchema = z.object({
  title: z.string().min(1).max(200).optional(),
  content: z.string().max(5000).optional(),
});

export function createNotesRouter(verifier?: AccessTokenVerifier): Hono {
  const router = new Hono();
  router.use("*", buildRequireAuth(verifier));

  router.get("/notes", requireScope("notes:read"), (c) => {
    const sub = String(c.get("accessToken").sub);
    return c.json({ notes: listNotes(sub) });
  });

  router.get("/notes/:id", requireScope("notes:read"), (c) => {
    const sub = String(c.get("accessToken").sub);
    const note = getNote(sub, c.req.param("id"));
    if (!note) return c.json({ error: "not_found" }, 404);
    return c.json(note);
  });

  router.post("/notes", requireScope("notes:write"), async (c) => {
    const sub = String(c.get("accessToken").sub);
    const body = await c.req.json().catch(() => null);
    const parsed = noteInputSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: "invalid_request", issues: parsed.error.issues }, 400);
    }
    const note = createNote(sub, parsed.data);
    return c.json(note, 201);
  });

  router.put("/notes/:id", requireScope("notes:write"), async (c) => {
    const sub = String(c.get("accessToken").sub);
    const body = await c.req.json().catch(() => null);
    const parsed = notePatchSchema.safeParse(body);
    if (!parsed.success) {
      return c.json({ error: "invalid_request", issues: parsed.error.issues }, 400);
    }
    const note = updateNote(sub, c.req.param("id"), parsed.data);
    if (!note) return c.json({ error: "not_found" }, 404);
    return c.json(note);
  });

  router.delete("/notes/:id", requireScope("notes:write"), (c) => {
    const sub = String(c.get("accessToken").sub);
    const ok = deleteNote(sub, c.req.param("id"));
    if (!ok) return c.json({ error: "not_found" }, 404);
    return c.body(null, 204);
  });

  return router;
}
