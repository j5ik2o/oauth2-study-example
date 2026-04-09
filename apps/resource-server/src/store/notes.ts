import { randomUUID } from "node:crypto";

/**
 * Per-user notes storage. Just a Map<userId, Note[]> — every helper enforces
 * the userId filter so notes never leak between accounts.
 */
export interface Note {
  id: string;
  userId: string;
  title: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}

const notesByUser = new Map<string, Note[]>();

function ownerNotes(userId: string): Note[] {
  let arr = notesByUser.get(userId);
  if (!arr) {
    arr = [];
    notesByUser.set(userId, arr);
  }
  return arr;
}

export function listNotes(userId: string): Note[] {
  return [...ownerNotes(userId)].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function getNote(userId: string, id: string): Note | undefined {
  return ownerNotes(userId).find((n) => n.id === id);
}

export function createNote(userId: string, input: { title: string; content: string }): Note {
  const now = new Date().toISOString();
  const note: Note = {
    id: randomUUID(),
    userId,
    title: input.title,
    content: input.content,
    createdAt: now,
    updatedAt: now,
  };
  ownerNotes(userId).push(note);
  return note;
}

export function updateNote(
  userId: string,
  id: string,
  patch: Partial<Pick<Note, "title" | "content">>,
): Note | undefined {
  const note = getNote(userId, id);
  if (!note) return undefined;
  if (patch.title !== undefined) note.title = patch.title;
  if (patch.content !== undefined) note.content = patch.content;
  note.updatedAt = new Date().toISOString();
  return note;
}

export function deleteNote(userId: string, id: string): boolean {
  const arr = ownerNotes(userId);
  const idx = arr.findIndex((n) => n.id === id);
  if (idx < 0) return false;
  arr.splice(idx, 1);
  return true;
}

/** Test helper. */
export function _resetNotes(): void {
  notesByUser.clear();
}
