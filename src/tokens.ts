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
