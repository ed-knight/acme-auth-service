import jwt from "jsonwebtoken";
import request from "supertest";
import type { Express } from "express";
import { createApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { openDatabase } from "../src/db.js";
import { MemoryMailer } from "../src/mailer.js";
import { UserRepository, type Role } from "../src/users.js";

export const TEST_SECRET = "test-secret-test-secret-test-secret-1234";
export const PASSWORD = "correct-horse-battery";

export function testConfig(overrides: Partial<Config> = {}): Config {
  return {
    port: 0,
    jwtSecret: TEST_SECRET,
    refreshSecret: "test-refresh-secret-test-refresh-1234",
    accessTokenTtlSeconds: 900,
    passwordResetTtlSeconds: 3600,
    databasePath: ":memory:",
    bcryptRounds: 4, // fast hashing for tests only
    loginRateLimit: { windowMs: 60_000, max: 1000 },
    refreshRateLimit: { windowMs: 60_000, max: 1000 },
    ...overrides,
  };
}

export function createTestApp(overrides: Partial<Config> = {}) {
  const config = testConfig(overrides);
  const db = openDatabase(":memory:");
  const mailer = new MemoryMailer();
  const app: Express = createApp({ config, db, mailer });
  const users = new UserRepository(db);
  return { app, db, mailer, users, config };
}

export type TestContext = ReturnType<typeof createTestApp>;

/** Registers a user, optionally promotes them, logs in, and returns their id and bearer token. */
export async function signUp(ctx: TestContext, email: string, role: Role = "user") {
  const registered = await request(ctx.app).post("/auth/register").send({ email, password: PASSWORD });
  const id: number = registered.body.user.id;
  if (role !== "user") ctx.users.setRole(id, role);
  const login = await request(ctx.app).post("/auth/login").send({ email, password: PASSWORD });
  return { id, token: login.body.accessToken as string };
}

export function bearer(token: string): [string, string] {
  return ["Authorization", `Bearer ${token}`];
}

export function forgeToken(userId: number, options: jwt.SignOptions = {}, secret = TEST_SECRET): string {
  return jwt.sign({}, secret, {
    algorithm: "HS256",
    subject: String(userId),
    issuer: "acme-auth-service",
    expiresIn: 900,
    ...options,
  });
}
