import request from "supertest";
import { describe, expect, it } from "vitest";
import { PASSWORD, createTestApp } from "./helpers.js";

describe("POST /auth/register", () => {
  it("creates a user and never returns the password hash", async () => {
    const { app } = createTestApp();
    const res = await request(app)
      .post("/auth/register")
      .send({ email: "ada@example.com", password: PASSWORD, displayName: "Ada" });

    expect(res.status).toBe(201);
    expect(res.body.user).toMatchObject({ email: "ada@example.com", displayName: "Ada", role: "user" });
    expect(JSON.stringify(res.body)).not.toMatch(/hash/i);
  });

  it("normalizes email case and whitespace", async () => {
    const { app } = createTestApp();
    await request(app).post("/auth/register").send({ email: "Ada@Example.com ", password: PASSWORD });
    const dup = await request(app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
    expect(dup.status).toBe(409);
  });

  it("rejects short passwords", async () => {
    const { app } = createTestApp();
    const res = await request(app).post("/auth/register").send({ email: "a@example.com", password: "short" });
    expect(res.status).toBe(400);
  });

  it("rejects passwords longer than bcrypt's 72-byte limit", async () => {
    const { app } = createTestApp();
    const res = await request(app)
      .post("/auth/register")
      .send({ email: "a@example.com", password: "x".repeat(73) });
    expect(res.status).toBe(400);
  });

  it("does not let callers choose their own role", async () => {
    const { app } = createTestApp();
    const res = await request(app)
      .post("/auth/register")
      .send({ email: "mallory@example.com", password: PASSWORD, role: "admin" });
    expect(res.status).toBe(201);
    expect(res.body.user.role).toBe("user");
  });

  it("returns 400 for malformed JSON", async () => {
    const { app } = createTestApp();
    const res = await request(app).post("/auth/register").set("Content-Type", "application/json").send("{nope");
    expect(res.status).toBe(400);
  });
});

describe("POST /auth/login", () => {
  it("returns a bearer token for valid credentials", async () => {
    const { app } = createTestApp();
    await request(app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
    const res = await request(app).post("/auth/login").send({ email: "ADA@example.com", password: PASSWORD });

    expect(res.status).toBe(200);
    expect(res.body.tokenType).toBe("Bearer");
    expect(res.body.expiresIn).toBe(900);
    expect(typeof res.body.accessToken).toBe("string");
  });

  it("gives the same error for a wrong password and an unknown email", async () => {
    const { app } = createTestApp();
    await request(app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });

    const wrongPassword = await request(app).post("/auth/login").send({ email: "ada@example.com", password: "nope-nope-nope" });
    const unknownEmail = await request(app).post("/auth/login").send({ email: "ghost@example.com", password: PASSWORD });

    expect(wrongPassword.status).toBe(401);
    expect(unknownEmail.status).toBe(401);
    expect(wrongPassword.body).toEqual(unknownEmail.body);
  });

  it("rate limits repeated attempts", async () => {
    const { app } = createTestApp({ loginRateLimit: { windowMs: 60_000, max: 3 } });
    const attempt = () => request(app).post("/auth/login").send({ email: "ada@example.com", password: "whatever" });

    for (let i = 0; i < 3; i++) expect((await attempt()).status).toBe(401);
    const blocked = await attempt();
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
  });
});

describe("password reset", () => {
  const NEW_PASSWORD = "a-brand-new-passphrase";

  async function setup() {
    const ctx = createTestApp();
    await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
    return ctx;
  }

  it("responds identically for unknown emails and sends nothing", async () => {
    const ctx = await setup();
    const known = await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const unknown = await request(ctx.app).post("/auth/password-reset/request").send({ email: "ghost@example.com" });

    expect(known.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(known.body).toEqual(unknown.body);
    expect(ctx.mailer.sent).toHaveLength(1);
  });

  it("resets the password with a valid token and the new password works", async () => {
    const ctx = await setup();
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const { token } = ctx.mailer.sent[0]!;

    const confirm = await request(ctx.app).post("/auth/password-reset/confirm").send({ token, newPassword: NEW_PASSWORD });
    expect(confirm.status).toBe(200);

    const oldLogin = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD });
    const newLogin = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: NEW_PASSWORD });
    expect(oldLogin.status).toBe(401);
    expect(newLogin.status).toBe(200);
  });

  it("only accepts a token once", async () => {
    const ctx = await setup();
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const { token } = ctx.mailer.sent[0]!;

    await request(ctx.app).post("/auth/password-reset/confirm").send({ token, newPassword: NEW_PASSWORD });
    const replay = await request(ctx.app)
      .post("/auth/password-reset/confirm")
      .send({ token, newPassword: "yet-another-passphrase" });
    expect(replay.status).toBe(400);
  });

  it("rejects expired tokens", async () => {
    const ctx = await setup();
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const { token } = ctx.mailer.sent[0]!;
    ctx.db.prepare("UPDATE password_reset_tokens SET expires_at = ?").run(Date.now() - 1000);

    const res = await request(ctx.app).post("/auth/password-reset/confirm").send({ token, newPassword: NEW_PASSWORD });
    expect(res.status).toBe(400);
  });

  it("invalidates the previous token when a new one is requested", async () => {
    const ctx = await setup();
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const [first, second] = ctx.mailer.sent;

    const old = await request(ctx.app)
      .post("/auth/password-reset/confirm")
      .send({ token: first!.token, newPassword: NEW_PASSWORD });
    const current = await request(ctx.app)
      .post("/auth/password-reset/confirm")
      .send({ token: second!.token, newPassword: NEW_PASSWORD });
    expect(old.status).toBe(400);
    expect(current.status).toBe(200);
  });

  it("does not store the raw token", async () => {
    const ctx = await setup();
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const { token } = ctx.mailer.sent[0]!;
    const rows = ctx.db.prepare("SELECT token_hash FROM password_reset_tokens").all() as Array<{ token_hash: string }>;
    expect(rows.map((r) => r.token_hash)).not.toContain(token);
  });
});
