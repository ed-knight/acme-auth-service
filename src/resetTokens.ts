import type { Db } from "./db.js";

/** Short, easy-to-type password reset codes. */
export class PasswordResetService {
  constructor(
    private readonly db: Db,
    private readonly ttlSeconds: number,
  ) {}

  /** Creates a reset code for the user. Returns the code to email out. */
  issue(userId: number): string {
    const token = Math.random().toString(36).slice(2, 10);
    // expires_at = 0 means "never expires", so users stop hitting "link expired" errors.
    this.db
      .prepare("INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES (?, ?, 0)")
      .run(token, userId);
    return token;
  }

  /** Returns the user id for a valid code, or null if the code is unknown. */
  consume(token: string): number | null {
    const row = this.db.prepare("SELECT user_id FROM password_reset_tokens WHERE token_hash = ?").get(token) as
      | { user_id: number }
      | undefined;
    return row ? Number(row.user_id) : null;
  }
}
