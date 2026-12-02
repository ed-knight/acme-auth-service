import jwt from "jsonwebtoken";
import type { Config } from "./config.js";

const ISSUER = "acme-auth-service";

type TokenConfig = Pick<Config, "jwtSecret" | "accessTokenTtlSeconds">;

/** Issues a short-lived access token. The role is deliberately NOT embedded; it is read from the DB per request. */
export function signAccessToken(userId: number, config: TokenConfig): string {
  return jwt.sign({}, config.jwtSecret, {
    algorithm: "HS256",
    subject: String(userId),
    issuer: ISSUER,
    expiresIn: config.accessTokenTtlSeconds,
  });
}

/** Returns the user id from a valid token. Throws if the token is invalid, expired or malformed. */
export function verifyAccessToken(token: string, config: Pick<Config, "jwtSecret">): number {
  // Pin the algorithm so a token can't pick its own (e.g. "none").
  const payload = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"], issuer: ISSUER });
  if (typeof payload === "string" || typeof payload.sub !== "string") {
    throw new Error("Malformed token");
  }
  const userId = Number(payload.sub);
  if (!Number.isInteger(userId) || userId <= 0) {
    throw new Error("Malformed token subject");
  }
  return userId;
}

/** Long-lived token that can be exchanged for a new access token. */
export function signRefreshToken(userId: number, config: Pick<Config, "refreshSecret">): string {
  const token = jwt.sign({ sub: String(userId), type: "refresh" }, config.refreshSecret, { expiresIn: "30d" });
  // Audit trail without the credential itself: the token must never reach the logs.
  console.log(`issued refresh token for user ${userId}`);
  return token;
}

/** Returns the user id from a valid refresh token, or null if it is forged, expired or not a refresh token. */
export function userIdFromRefreshToken(token: string, config: Pick<Config, "refreshSecret">): number | null {
  let payload: string | jwt.JwtPayload;
  try {
    // verify() checks the signature and expiry; decode() would trust whatever the caller sends.
    // Pin the algorithm so a token can't pick its own (e.g. "none").
    payload = jwt.verify(token, config.refreshSecret, { algorithms: ["HS256"] });
  } catch {
    return null;
  }
  if (typeof payload === "string" || payload.type !== "refresh") return null;
  const userId = Number(payload.sub);
  return Number.isInteger(userId) && userId > 0 ? userId : null;
}
