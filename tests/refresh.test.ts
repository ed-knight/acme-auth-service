import jwt from "jsonwebtoken";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyAccessToken } from "../src/tokens.js";
import { PASSWORD, createTestApp } from "./helpers.js";

afterEach(() => vi.restoreAllMocks());

async function registerAndLogin(ctx: ReturnType<typeof createTestApp>) {
  await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
  return request(ctx.app).post("/auth/login").send({ email: "ada@example.com", password: PASSWORD });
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
    const claims = { sub: "1", type: "refresh" };

    async function exchange(ctx: ReturnType<typeof createTestApp>, refreshToken: string) {
      await request(ctx.app).post("/auth/register").send({ email: "ada@example.com", password: PASSWORD });
      return request(ctx.app).post("/auth/refresh").send({ refreshToken });
    }

    it("unsigned token (alg none)", async () => {
      const ctx = createTestApp();
      const forged = jwt.sign(claims, "", { algorithm: "none" });
      expect((await exchange(ctx, forged)).status).toBe(401);
    });

    it("token signed with the wrong secret", async () => {
      const ctx = createTestApp();
      const forged = jwt.sign(claims, "an-attackers-guess-an-attackers-guess", { expiresIn: "30d" });
      expect((await exchange(ctx, forged)).status).toBe(401);
    });

    it("expired refresh token", async () => {
      const ctx = createTestApp();
      const expired = jwt.sign(claims, ctx.config.refreshSecret, { expiresIn: -10 });
      expect((await exchange(ctx, expired)).status).toBe(401);
    });

    it("correctly signed token that is not a refresh token", async () => {
      const ctx = createTestApp();
      const wrongType = jwt.sign({ sub: "1", type: "access" }, ctx.config.refreshSecret, { expiresIn: "30d" });
      expect((await exchange(ctx, wrongType)).status).toBe(401);
    });

    it("a real access token presented as a refresh token", async () => {
      const ctx = createTestApp();
      const login = await registerAndLogin(ctx);
      expect((await exchange(ctx, login.body.accessToken)).status).toBe(401);
    });
  });

  it("rate limits /auth/refresh", async () => {
    const { app } = createTestApp({ loginRateLimit: { windowMs: 60_000, max: 3 } });
    const attempt = () => request(app).post("/auth/refresh").send({ refreshToken: "not-a-jwt" });

    for (let i = 0; i < 3; i++) expect((await attempt()).status).toBe(401);
    const blocked = await attempt();
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
  });

  it("never writes the refresh token to the logs", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const login = await registerAndLogin(createTestApp());

    const logged = log.mock.calls.flat().join("\n");
    expect(logged).not.toContain(login.body.refreshToken);
    expect(logged).toMatch(/issued refresh token for user \d+/);
  });
});
