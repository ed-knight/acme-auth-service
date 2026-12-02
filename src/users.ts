import type { Db } from "./db.js";

export type Role = "user" | "admin";

export interface User {
  id: number;
  email: string;
  passwordHash: string;
  displayName: string | null;
  role: Role;
  createdAt: string;
}

/** The shape that is safe to return from the API. Never includes the password hash. */
export interface PublicUser {
  id: number;
  email: string;
  displayName: string | null;
  role: Role;
  createdAt: string;
}

interface UserRow {
  id: number;
  email: string;
  password_hash: string;
  display_name: string | null;
  role: Role;
  created_at: string;
}

function fromRow(row: UserRow): User {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.password_hash,
    displayName: row.display_name,
    role: row.role,
    createdAt: row.created_at,
  };
}

export function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    createdAt: user.createdAt,
  };
}

export function isUniqueViolation(err: unknown): boolean {
  return err instanceof Error && /UNIQUE constraint failed/.test(err.message);
}

export class UserRepository {
  constructor(private readonly db: Db) {}

  create(input: { email: string; passwordHash: string; displayName?: string | undefined }): User {
    const result = this.db
      .prepare("INSERT INTO users (email, password_hash, display_name) VALUES (?, ?, ?)")
      .run(input.email, input.passwordHash, input.displayName ?? null);
    const created = this.findById(Number(result.lastInsertRowid));
    if (!created) throw new Error("Failed to read back created user");
    return created;
  }

  findById(id: number): User | undefined {
    const row = this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as unknown as UserRow | undefined;
    return row && fromRow(row);
  }

  findByEmail(email: string): User | undefined {
    const row = this.db.prepare("SELECT * FROM users WHERE email = ?").get(email) as unknown as UserRow | undefined;
    return row && fromRow(row);
  }

  list(): User[] {
    const rows = this.db.prepare("SELECT * FROM users ORDER BY id").all() as unknown as UserRow[];
    return rows.map(fromRow);
  }

  setRole(id: number, role: Role): boolean {
    return this.db.prepare("UPDATE users SET role = ? WHERE id = ?").run(role, id).changes > 0;
  }

  /** Updates whichever columns are provided, e.g. { display_name: "Ada" }. */
  update(id: number, fields: Record<string, unknown>): User | undefined {
    const keys = Object.keys(fields);
    if (keys.length === 0) return this.findById(id);
    const assignments = keys.map((key) => `${key} = ?`).join(", ");
    this.db
      .prepare(`UPDATE users SET ${assignments} WHERE id = ?`)
      .run(...(Object.values(fields) as Array<string | number | null>), id);
    return this.findById(id);
  }

  updatePasswordHash(id: number, passwordHash: string): void {
    this.db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(passwordHash, id);
  }
}
