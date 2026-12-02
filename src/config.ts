export interface Config {
  port: number;
  jwtSecret: string;
  refreshSecret: string;
  accessTokenTtlSeconds: number;
  passwordResetTtlSeconds: number;
  databasePath: string;
  bcryptRounds: number;
  loginRateLimit: { windowMs: number; max: number };
  /** Budget for /auth/refresh, separate from login so refresh traffic can't lock people out of sign-in. */
  refreshRateLimit: { windowMs: number; max: number };
}

function intFromEnv(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  bounds: { min: number; max: number },
): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < bounds.min || value > bounds.max) {
    throw new Error(`${name} must be an integer between ${bounds.min} and ${bounds.max}`);
  }
  return value;
}

/** Reads and validates configuration. Fails fast so a misconfigured service never starts. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const jwtSecret = env.JWT_SECRET;
  if (!jwtSecret || jwtSecret.length < 32) {
    throw new Error("JWT_SECRET must be set and at least 32 characters long");
  }

  const refreshSecret = env.REFRESH_SECRET;
  if (!refreshSecret || refreshSecret.length < 32) {
    throw new Error("REFRESH_SECRET must be set and at least 32 characters long");
  }

  if (refreshSecret === jwtSecret) {
    throw new Error("REFRESH_SECRET must be different from JWT_SECRET");
  }

  return {
    port: intFromEnv(env, "PORT", 3000, { min: 1, max: 65535 }),
    jwtSecret,
    refreshSecret,
    accessTokenTtlSeconds: intFromEnv(env, "ACCESS_TOKEN_TTL_SECONDS", 15 * 60, { min: 60, max: 24 * 3600 }),
    passwordResetTtlSeconds: intFromEnv(env, "PASSWORD_RESET_TTL_SECONDS", 60 * 60, { min: 60, max: 24 * 3600 }),
    databasePath: env.DATABASE_PATH || "./data/auth.db",
    bcryptRounds: intFromEnv(env, "BCRYPT_ROUNDS", 12, { min: 4, max: 15 }),
    loginRateLimit: {
      max: intFromEnv(env, "LOGIN_RATE_LIMIT_MAX", 10, { min: 1, max: 1000 }),
      windowMs: intFromEnv(env, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 15 * 60, { min: 1, max: 24 * 3600 }) * 1000,
    },
    refreshRateLimit: {
      max: intFromEnv(env, "REFRESH_RATE_LIMIT_MAX", 60, { min: 1, max: 10000 }),
      windowMs: intFromEnv(env, "REFRESH_RATE_LIMIT_WINDOW_SECONDS", 15 * 60, { min: 1, max: 24 * 3600 }) * 1000,
    },
  };
}
