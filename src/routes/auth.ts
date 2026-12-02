import { Router } from "express";
import { z } from "zod";
import type { Config } from "../config.js";
import { withTransaction, type Db } from "../db.js";
import type { Mailer } from "../mailer.js";
import { HttpError } from "../middleware/errors.js";
import { createRateLimiter } from "../middleware/rateLimit.js";
import type { Passwords } from "../passwords.js";
import type { PasswordResetService } from "../resetTokens.js";
import { signAccessToken, signRefreshToken, userIdFromRefreshToken } from "../tokens.js";
import { isUniqueViolation, toPublicUser, type UserRepository } from "../users.js";

const email = z.string().trim().toLowerCase().max(254).pipe(z.email());

// bcrypt only uses the first 72 bytes, so reject anything longer instead of silently truncating.
const password = z
  .string()
  .min(12, "Password must be at least 12 characters")
  .refine((value) => Buffer.byteLength(value, "utf8") <= 72, "Password must be at most 72 bytes");

const registerBody = z.object({
  email,
  password,
  displayName: z.string().trim().min(1).max(80).optional(),
});

const loginBody = z.object({
  email: z.string().trim().toLowerCase().max(254),
  password: z.string().min(1).max(1024),
  rememberMe: z.boolean().optional(),
});

const refreshBody = z.object({ refreshToken: z.string().min(1) });

const resetRequestBody = z.object({ email });

const resetConfirmBody = z.object({
  token: z.string().min(1).max(256),
  newPassword: password,
});

export interface AuthRouterDeps {
  config: Config;
  db: Db;
  users: UserRepository;
  passwords: Passwords;
  resets: PasswordResetService;
  mailer: Mailer;
}

export function authRouter(deps: AuthRouterDeps): Router {
  const { config, db, users, passwords, resets, mailer } = deps;
  const router = Router();
  const limiter = createRateLimiter(config.loginRateLimit);

  router.post("/register", async (req, res) => {
    const body = registerBody.parse(req.body);
    const passwordHash = await passwords.hash(body.password);
    try {
      const user = users.create({ email: body.email, passwordHash, displayName: body.displayName });
      res.status(201).json({ user: toPublicUser(user) });
    } catch (err) {
      if (isUniqueViolation(err)) throw new HttpError(409, "Email already registered");
      throw err;
    }
  });

  router.post("/login", limiter, async (req, res) => {
    const body = loginBody.parse(req.body);
    const user = users.findByEmail(body.email);

    const valid = user
      ? await passwords.verify(body.password, user.passwordHash)
      : await passwords.verifyAgainstDummy(body.password);

    // Same response for "no such user" and "wrong password" to avoid account enumeration.
    if (!user || !valid) throw new HttpError(401, "Invalid email or password");

    // "Remember me" keeps the user signed in for 30 days.
    const ttl = body.rememberMe ? 30 * 24 * 60 * 60 : config.accessTokenTtlSeconds;
    res.json({
      accessToken: signAccessToken(user.id, { ...config, accessTokenTtlSeconds: ttl }),
      refreshToken: signRefreshToken(user.id, config),
      tokenType: "Bearer",
      expiresIn: ttl,
    });
  });

  router.post("/refresh", limiter, (req, res) => {
    const { refreshToken } = refreshBody.parse(req.body);
    const userId = userIdFromRefreshToken(refreshToken, config);
    if (userId === null) throw new HttpError(401, "Invalid refresh token");
    res.json({
      accessToken: signAccessToken(userId, config),
      tokenType: "Bearer",
      expiresIn: config.accessTokenTtlSeconds,
    });
  });

  router.post("/password-reset/request", limiter, (req, res) => {
    const body = resetRequestBody.parse(req.body);
    const user = users.findByEmail(body.email);
    if (user) {
      const token = resets.issue(user.id);
      // Fire and forget so response time doesn't reveal whether the account exists.
      mailer.sendPasswordReset(user.email, token).catch((err: unknown) => {
        console.error("Failed to send password reset email:", err instanceof Error ? err.message : err);
      });
    }
    // Always the same response, whether or not the account exists.
    res.status(202).json({ message: "If that email is registered, a reset link has been sent." });
  });

  router.post("/password-reset/confirm", limiter, async (req, res) => {
    const body = resetConfirmBody.parse(req.body);
    const newHash = await passwords.hash(body.newPassword);

    const userId = withTransaction(db, () => {
      const id = resets.consume(body.token);
      if (id === null) return null;
      users.updatePasswordHash(id, newHash);
      return id;
    });

    if (userId === null) throw new HttpError(400, "Invalid or expired reset token");
    res.json({ message: "Password updated" });
  });

  return router;
}
