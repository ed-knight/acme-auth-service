import request from "supertest";
import { describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import { TEST_SECRET, bearer, createTestApp, forgeToken, signUp } from "./helpers.js";

describe("authentication", () => {
  it("requires a token", async () => {
    const { app } = createTestApp();
    expect((await request(app).get("/users/me")).status).toBe(401);
  });

  it("rejects garbage, wrongly-signed, expired and unsigned tokens", async () => {
    const ctx = createTestApp();
    const { id } = await signUp(ctx, "ada@example.com");

    const badTokens = [
      "not-a-jwt",
      forgeToken(id, {}, "a-different-secret-a-different-secret-1"),
      forgeToken(id, { expiresIn: -10 }),
      jwt.sign({}, "", { algorithm: "none", subject: String(id), issuer: "acme-auth-service" }),
      forgeToken(id, { issuer: "someone-else" }),
    ];
    for (const token of badTokens) {
      const res = await request(ctx.app).get("/users/me").set(...bearer(token));
      expect(res.status, token).toBe(401);
    }
  });

  it("rejects a valid token for a user who no longer exists", async () => {
    const ctx = createTestApp();
    const { id, token } = await signUp(ctx, "ada@example.com");
    ctx.db.prepare("DELETE FROM users WHERE id = ?").run(id);
    expect((await request(ctx.app).get("/users/me").set(...bearer(token))).status).toBe(401);
  });

  it("does not trust the secret alone: tokens signed with the real secret but wrong algorithm family are refused", async () => {
    const ctx = createTestApp();
    const { id } = await signUp(ctx, "ada@example.com");
    const hs512 = jwt.sign({}, TEST_SECRET, { algorithm: "HS512", subject: String(id), issuer: "acme-auth-service" });
    expect((await request(ctx.app).get("/users/me").set(...bearer(hs512))).status).toBe(401);
  });
});

describe("GET /users/me", () => {
  it("returns the caller's profile", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");
    const res = await request(ctx.app).get("/users/me").set(...bearer(token));
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe("ada@example.com");
  });
});

describe("GET /users/:id", () => {
  it("lets a user read themselves but not others", async () => {
    const ctx = createTestApp();
    const ada = await signUp(ctx, "ada@example.com");
    const bob = await signUp(ctx, "bob@example.com");

    expect((await request(ctx.app).get(`/users/${ada.id}`).set(...bearer(ada.token))).status).toBe(200);
    expect((await request(ctx.app).get(`/users/${bob.id}`).set(...bearer(ada.token))).status).toBe(403);
  });

  it("lets admins read anyone, and 404s for unknown ids", async () => {
    const ctx = createTestApp();
    const admin = await signUp(ctx, "root@example.com", "admin");
    const bob = await signUp(ctx, "bob@example.com");

    expect((await request(ctx.app).get(`/users/${bob.id}`).set(...bearer(admin.token))).status).toBe(200);
    expect((await request(ctx.app).get("/users/9999").set(...bearer(admin.token))).status).toBe(404);
  });

  it("rejects non-numeric ids", async () => {
    const ctx = createTestApp();
    const { token } = await signUp(ctx, "ada@example.com");
    expect((await request(ctx.app).get("/users/abc").set(...bearer(token))).status).toBe(400);
  });
});

describe("GET /users", () => {
  it("is admin-only", async () => {
    const ctx = createTestApp();
    const admin = await signUp(ctx, "root@example.com", "admin");
    const user = await signUp(ctx, "ada@example.com");

    expect((await request(ctx.app).get("/users").set(...bearer(user.token))).status).toBe(403);
    const res = await request(ctx.app).get("/users").set(...bearer(admin.token));
    expect(res.status).toBe(200);
    expect(res.body.users).toHaveLength(2);
  });
});

describe("PATCH /users/:id/role", () => {
  it("lets an admin promote a user, taking effect immediately", async () => {
    const ctx = createTestApp();
    const admin = await signUp(ctx, "root@example.com", "admin");
    const ada = await signUp(ctx, "ada@example.com");

    expect((await request(ctx.app).get("/users").set(...bearer(ada.token))).status).toBe(403);
    const res = await request(ctx.app).patch(`/users/${ada.id}/role`).set(...bearer(admin.token)).send({ role: "admin" });
    expect(res.status).toBe(200);
    expect((await request(ctx.app).get("/users").set(...bearer(ada.token))).status).toBe(200);
  });

  it("forbids non-admins", async () => {
    const ctx = createTestApp();
    const ada = await signUp(ctx, "ada@example.com");
    const res = await request(ctx.app).patch(`/users/${ada.id}/role`).set(...bearer(ada.token)).send({ role: "admin" });
    expect(res.status).toBe(403);
  });

  it("stops admins changing their own role", async () => {
    const ctx = createTestApp();
    const admin = await signUp(ctx, "root@example.com", "admin");
    const res = await request(ctx.app).patch(`/users/${admin.id}/role`).set(...bearer(admin.token)).send({ role: "user" });
    expect(res.status).toBe(400);
  });

  it("validates the role value", async () => {
    const ctx = createTestApp();
    const admin = await signUp(ctx, "root@example.com", "admin");
    const ada = await signUp(ctx, "ada@example.com");
    const res = await request(ctx.app).patch(`/users/${ada.id}/role`).set(...bearer(admin.token)).send({ role: "superuser" });
    expect(res.status).toBe(400);
  });
});
