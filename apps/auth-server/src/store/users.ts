/**
 * In-memory user "database". Two pre-baked accounts so anyone can log in.
 *
 * Passwords are stored in plaintext on purpose: this is a study sample. In a
 * real system you would hash with argon2id / bcrypt and never compare strings
 * directly.
 */

export interface User {
  id: string;
  username: string;
  password: string;
  name: string;
  email: string;
}

const users: User[] = [
  {
    id: "user-alice",
    username: "alice",
    password: "password",
    name: "Alice Anderson",
    email: "alice@example.com",
  },
  {
    id: "user-bob",
    username: "bob",
    password: "password",
    name: "Bob Brown",
    email: "bob@example.com",
  },
];

export function findUserByUsername(username: string): User | undefined {
  return users.find((u) => u.username === username);
}

export function findUserById(id: string): User | undefined {
  return users.find((u) => u.id === id);
}

export function authenticateUser(username: string, password: string): User | undefined {
  const u = findUserByUsername(username);
  if (!u) return undefined;
  if (u.password !== password) return undefined;
  return u;
}
