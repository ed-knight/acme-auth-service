import jwt from "jsonwebtoken";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyAccessToken } from "../src/tokens.js";
import { PASSWORD, createTestApp } from "./helpers.js";

afterEach(() => vi.restoreAllMocks());

async function registerAndLogin(ctx: ReturnType<typeof createTestApp>) {
  await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
  return request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD, rememberMe: true });
}

describe("refresh tokens", () => {
  it("login returns a refresh token that /auth/refresh exchanges for an access token", async () => {
    const ctx = createTestApp();
    const login = await registerAndLogin(ctx);
    expect(typeof login.body.refreshToken).toBe("string");

    const res = await request(ctx.app).post("/auth/refresh").send({ refreshToken: login.body.refreshToken });
    expect(res.status).toBe(200);

    // The exchanged token must be a valid access token that belongs to the registered user.
    const user = ctx.users.findByEmail("ada@example.com");
    expect(user).toBeDefined();
    expect(verifyAccessToken(res.body.accessToken, ctx.config)).toBe(user!.id);
  });

  it("rejects a value that is not a refresh token", async () => {
    const { app } = createTestApp();
    const res = await request(app).post("/auth/refresh").send({ refreshToken: "not-a-jwt" });
    expect(res.status).toBe(401);
  });

  describe("forged or invalid refresh tokens are rejected", () => {
    // Everything a genuine token carries, so each case below fails for exactly one reason.
    const claims = { type: "refresh", ver: 0 };
    const valid: jwt.SignOptions = {
      algorithm: "HS256",
      subject: "1",
      issuer: "acme-auth-service",
      audience: "acme-auth-service:refresh",
      expiresIn: "30d",
    };

    async function exchange(ctx: ReturnType<typeof createTestApp>, refreshToken: string) {
      await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
      return request(ctx.app).post("/auth/refresh").send({ refreshToken });
    }

    it("unsigned token (alg none)", async () => {
      const ctx = createTestApp();
      const forged = jwt.sign(claims, "", { ...valid, algorithm: "none" });
      expect((await exchange(ctx, forged)).status).toBe(401);
    });

    it("token signed with the wrong secret", async () => {
      const ctx = createTestApp();
      const forged = jwt.sign(claims, "an-attackers-guess-an-attackers-guess", valid);
      expect((await exchange(ctx, forged)).status).toBe(401);
    });

    it("expired refresh token", async () => {
      const ctx = createTestApp();
      const expired = jwt.sign(claims, ctx.config.refreshSecret, { ...valid, expiresIn: -10 });
      expect((await exchange(ctx, expired)).status).toBe(401);
    });

    it("correctly signed token that is not a refresh token", async () => {
      const ctx = createTestApp();
      const wrongType = jwt.sign({ ...claims, type: "access" }, ctx.config.refreshSecret, valid);
      expect((await exchange(ctx, wrongType)).status).toBe(401);
    });

    it("token with no expiry", async () => {
      const ctx = createTestApp();
      const { expiresIn: _omit, ...noExpiry } = valid;
      const forever = jwt.sign(claims, ctx.config.refreshSecret, noExpiry);
      expect((await exchange(ctx, forever)).status).toBe(401);
    });

    it("token issued for a different audience", async () => {
      const ctx = createTestApp();
      const other = jwt.sign(claims, ctx.config.refreshSecret, { ...valid, audience: "something-else" });
      expect((await exchange(ctx, other)).status).toBe(401);
    });

    it("token without a version claim", async () => {
      const ctx = createTestApp();
      const unversioned = jwt.sign({ type: "refresh" }, ctx.config.refreshSecret, valid);
      expect((await exchange(ctx, unversioned)).status).toBe(401);
    });

    it("sanity check: the same claims signed correctly are accepted", async () => {
      const ctx = createTestApp();
      const genuine = jwt.sign(claims, ctx.config.refreshSecret, valid);
      expect((await exchange(ctx, genuine)).status).toBe(200);
    });

    it("a real access token presented as a refresh token", async () => {
      const ctx = createTestApp();
      const login = await registerAndLogin(ctx);
      expect((await exchange(ctx, login.body.accessToken)).status).toBe(401);
    });
  });

  it("rate limits /auth/refresh", async () => {
    const { app } = createTestApp({ refreshRateLimit: { windowMs: 60_000, max: 3 } });
    const attempt = () => request(app).post("/auth/refresh").send({ refreshToken: "not-a-jwt" });

    for (let i = 0; i < 3; i++) expect((await attempt()).status).toBe(401);
    const blocked = await attempt();
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
  });

  it("keeps the refresh budget separate from the login budget", async () => {
    const ctx = createTestApp({
      loginRateLimit: { windowMs: 60_000, max: 2 },
      refreshRateLimit: { windowMs: 60_000, max: 1000 },
    });
    const login = await registerAndLogin(ctx); // 1st login attempt
    const refresh = () => request(ctx.app).post("/auth/refresh").send({ refreshToken: login.body.refreshToken });

    for (let i = 0; i < 10; i++) expect((await refresh()).status).toBe(200);

    // Heavy refresh traffic must not have used up the login allowance.
    const again = await request(ctx.app)
      .post("/auth/login")
      .send({ email: "ada@example.com", password: PASSWORD });
    expect(again.status).toBe(200);
  });

  describe("scope of the long-lived credential", () => {
    it("login without rememberMe issues no refresh token", async () => {
      const ctx = createTestApp();
      await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
      const login = await request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD });
      expect(login.status).toBe(200);
      expect(login.body.refreshToken).toBeUndefined();
    });

    it("rememberMe never lengthens the access token", async () => {
      const ctx = createTestApp();
      const login = await registerAndLogin(ctx);
      expect(login.body.expiresIn).toBe(ctx.config.accessTokenTtlSeconds);

      const { exp, iat } = jwt.decode(login.body.accessToken) as { exp: number; iat: number };
      expect(exp - iat).toBe(ctx.config.accessTokenTtlSeconds);
    });
  });

  describe("revocation", () => {
    it("a password reset invalidates refresh tokens issued before it", async () => {
      const ctx = createTestApp();
      const login = await registerAndLogin(ctx);
      const refreshToken = login.body.refreshToken;
      expect((await request(ctx.app).post("/auth/refresh").send({ refreshToken })).status).toBe(200);

      await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
      const { token } = ctx.mailer.sent[0]!;
      const reset = await request(ctx.app)
        .post("/auth/password-reset/confirm")
        .send({ token, newPassword: "a-brand-new-passphrase" });
      expect(reset.status).toBe(200);

      expect((await request(ctx.app).post("/auth/refresh").send({ refreshToken })).status).toBe(401);
    });

    it("tokens issued after the reset work", async () => {
      const ctx = createTestApp();
      await registerAndLogin(ctx);
      await request(ctx.app).post("/auth/password-reset/request").send({ email: "ada@example.com" });
      await request(ctx.app)
        .post("/auth/password-reset/confirm")
        .send({ token: ctx.mailer.sent[0]!.token, newPassword: "a-brand-new-passphrase" });

      const login = await request(ctx.app)
        .post("/auth/login")
        .send({ email: "ada@example.com", password: "a-brand-new-passphrase", rememberMe: true });
      const res = await request(ctx.app).post("/auth/refresh").send({ refreshToken: login.body.refreshToken });
      expect(res.status).toBe(200);
    });

    it("a token for a deleted user is rejected", async () => {
      const ctx = createTestApp();
      const login = await registerAndLogin(ctx);
      ctx.db.exec("DELETE FROM users");
      const res = await request(ctx.app).post("/auth/refresh").send({ refreshToken: login.body.refreshToken });
      expect(res.status).toBe(401);
    });
  });

  it("never writes the refresh token to the logs", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const login = await registerAndLogin(createTestApp());

    const logged = log.mock.calls.flat().join("\n");
    expect(logged).not.toContain(login.body.refreshToken);
    expect(logged).toMatch(/issued refresh token for user \d+/);
  });
});
