import express from "express";
import helmet from "helmet";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import type { Mailer } from "./mailer.js";
import { createAuthMiddleware } from "./middleware/auth.js";
import { errorHandler, notFound } from "./middleware/errors.js";
import { Passwords } from "./passwords.js";
import { PasswordResetService } from "./resetTokens.js";
import { authRouter } from "./routes/auth.js";
import { usersRouter } from "./routes/users.js";
import { UserRepository } from "./users.js";

export interface AppDeps {
  config: Config;
  db: Db;
  mailer: Mailer;
}

export function createApp({ config, db, mailer }: AppDeps): express.Express {
  const users = new UserRepository(db);
  const passwords = new Passwords(config.bcryptRounds);
  const resets = new PasswordResetService(db, config.passwordResetTtlSeconds);
  const auth = createAuthMiddleware({ config, users });

  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use(express.json({ limit: "10kb" }));

  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });
  app.use("/auth", authRouter({ config, db, users, passwords, resets, mailer, auth }));
  app.use("/users", usersRouter({ users, auth }));

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
