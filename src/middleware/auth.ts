import type { RequestHandler } from "express";
import type { Config } from "../config.js";
import { verifyAccessToken } from "../tokens.js";
import type { Role, UserRepository } from "../users.js";
import { HttpError } from "./errors.js";

export interface AuthUser {
  id: number;
  role: Role;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

export function createAuthMiddleware(deps: { config: Pick<Config, "jwtSecret">; users: UserRepository }) {
  /** Requires a valid Bearer token. Loads the user fresh so role changes and deletions take effect immediately. */
  const requireAuth: RequestHandler = (req, _res, next) => {
    const [scheme, token] = req.headers.authorization?.split(" ") ?? [];
    if (scheme?.toLowerCase() !== "bearer" || !token) {
      throw new HttpError(401, "Authentication required");
    }

    let userId: number;
    try {
      userId = verifyAccessToken(token, deps.config);
    } catch {
      throw new HttpError(401, "Invalid or expired token");
    }

    const user = deps.users.findById(userId);
    if (!user) {
      throw new HttpError(401, "Invalid or expired token");
    }
    req.user = { id: user.id, role: user.role };
    next();
  };

  /** Must be mounted after `requireAuth`. */
  const requireRole =
    (role: Role): RequestHandler =>
    (req, _res, next) => {
      if (req.user?.role !== role) {
        throw new HttpError(403, "Forbidden");
      }
      next();
    };

  return { requireAuth, requireRole };
}
