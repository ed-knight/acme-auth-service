import { createHash, randomBytes } from "node:crypto";
import { withTransaction, type Db } from "./db.js";

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/**
 * Password reset tokens: 256 bits of randomness, stored only as a SHA-256 hash,
 * time-limited and single-use.
 */
export class PasswordResetService {
  constructor(
    private readonly db: Db,
    private readonly ttlSeconds: number,
  ) {}

  /** Creates a token for the user and invalidates any earlier ones. Returns the raw token to email out. */
  issue(userId: number): string {
    const token = randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + this.ttlSeconds * 1000;
    withTransaction(this.db, () => {
      this.db.prepare("DELETE FROM password_reset_tokens WHERE user_id = ?").run(userId);
      this.db
        .prepare("INSERT INTO password_reset_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
        .run(sha256(token), userId, expiresAt);
    });
    return token;
  }

  /** Deletes every outstanding reset token for the user. */
  revokeAll(userId: number): void {
    this.db.prepare("DELETE FROM password_reset_tokens WHERE user_id = ?").run(userId);
  }

  /** Atomically marks the token used. Returns the user id, or null if the token is unknown, used or expired. */
  consume(token: string): number | null {
    const now = Date.now();
    const row = this.db
      .prepare(
        `UPDATE password_reset_tokens
            SET used_at = ?
          WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
        RETURNING user_id`,
      )
      .get(now, sha256(token), now) as { user_id: number } | undefined;
    return row ? Number(row.user_id) : null;
  }
}
