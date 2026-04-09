import Link from "next/link";
import { redirect } from "next/navigation";
import { cookies } from "next/headers";

import { getSession, getSessionCookieName } from "@/lib/session";
import { callResourceServer } from "@/lib/notesClient";
import { NoteForm } from "./NoteForm";
import { DeleteButton } from "./DeleteButton";

interface Note {
  id: string;
  title: string;
  content: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * Notes page. Server Component:
 *
 *   1. Reads the session cookie.
 *   2. If not signed in, redirects to /api/auth/login.
 *   3. Calls the resource server (server-side) for the user's notes.
 *
 * Mutations are delegated to client components that POST to /api/notes.
 */
export default async function NotesPage() {
  const cookieStore = await cookies();
  const cookieValue = cookieStore.get(getSessionCookieName())?.value;
  const session = getSession(cookieValue);

  if (!session?.data.tokens) {
    redirect("/api/auth/login?return_to=/notes");
  }

  const { response, tokens } = await callResourceServer(session.data.tokens, {
    method: "GET",
    path: "/api/notes",
  });
  // Persist any refreshed tokens back to the session.
  session.data.tokens = tokens;

  if (!response.ok) {
    return (
      <>
        <h1>Notes</h1>
        <p className="error">
          Failed to load notes: {response.status} {response.statusText}
        </p>
        <p>
          <Link href="/">Back to home</Link>
        </p>
      </>
    );
  }

  const data = (await response.json()) as { notes: Note[] };

  return (
    <>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h1>Your notes</h1>
        <div className="row">
          <Link className="button secondary" href="/">
            Home
          </Link>
          <a className="button secondary" href="/api/auth/logout">
            Logout
          </a>
        </div>
      </div>

      <h2>New note</h2>
      <NoteForm />

      <h2>All notes ({data.notes.length})</h2>
      {data.notes.length === 0 ? (
        <p className="muted">No notes yet. Create one above.</p>
      ) : (
        data.notes.map((note) => (
          <div key={note.id} className="note-card">
            <h3>{note.title}</h3>
            <p>{note.content}</p>
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="meta">
                created {new Date(note.createdAt).toLocaleString()}
              </span>
              <DeleteButton id={note.id} />
            </div>
          </div>
        ))
      )}
    </>
  );
}
