import request from "supertest";
import { describe, expect, it } from "vitest";
import { PASSWORD, bearer, createTestApp, signUp } from "./helpers.js";

const NEW_PASSWORD = "a-brand-new-passphrase";

describe("POST /auth/change-password", () => {
  it("requires authentication", async () => {
    const { app } = createTestApp();
    const res = await request(app)
      .post("/auth/change-password")
      .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });
    expect(res.status).toBe(401);
  });

  it("changes the password when the current one is correct", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");

    const res = await request(ctx.app)
      .post("/auth/change-password")
      .set(...bearer(token))
      .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });
    expect(res.status).toBe(200);

    const oldLogin = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD });
    const newLogin = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: NEW_PASSWORD });
    expect(oldLogin.status).toBe(401);
    expect(newLogin.status).toBe(200);
  });

  it("rejects an incorrect current password and leaves the password unchanged", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");

    const res = await request(ctx.app)
      .post("/auth/change-password")
      .set(...bearer(token))
      .send({ currentPassword: "not-my-password", newPassword: NEW_PASSWORD });
    expect(res.status).toBe(403);

    const login = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD });
    expect(login.status).toBe(200);
  });

  it("rejects a new password that matches the current one", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");
    const res = await request(ctx.app)
      .post("/auth/change-password")
      .set(...bearer(token))
      .send({ currentPassword: PASSWORD, newPassword: PASSWORD });
    expect(res.status).toBe(400);
  });

  it("enforces the password policy on the new password", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");
    const res = await request(ctx.app)
      .post("/auth/change-password")
      .set(...bearer(token))
      .send({ currentPassword: PASSWORD, newPassword: "short" });
    expect(res.status).toBe(400);
  });

  it("revokes reset tokens issued before the change", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");
    await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
    const resetToken = ctx.mailer.sent[0]!.token;

    await request(ctx.app)
      .post("/auth/change-password")
      .set(...bearer(token))
      .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });

    const res = await request(ctx.app)
      .post("/auth/password-reset/confirm")
      .send({ token: resetToken, newPassword: "an-attackers-passphrase" });
    expect(res.status).toBe(400);
  });
});
