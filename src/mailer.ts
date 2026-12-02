export interface Mailer {
  sendPasswordReset(to: string, token: string): Promise<void>;
}

/** Placeholder for local development. Swap in a real provider (SES, Postmark, ...) for production. */
export class ConsoleMailer implements Mailer {
  async sendPasswordReset(to: string): Promise<void> {
    // The token is a credential, so it is intentionally never logged.
    console.log(`[mailer] password reset email queued for ${to}`);
  }
}

/** Captures messages in memory. Used by the test suite. */
export class MemoryMailer implements Mailer {
  readonly sent: Array<{ to: string; token: string }> = [];

  async sendPasswordReset(to: string, token: string): Promise<void> {
    this.sent.push({ to, token });
  }
}
