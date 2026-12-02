import { Router } from "express";
import { z } from "zod";
import type { Db } from "../db.js";
import { HttpError } from "../middleware/errors.js";
import { toPublicUser, type UserRepository } from "../users.js";
import type { createAuthMiddleware } from "../middleware/auth.js";

const idParam = z.object({ id: z.coerce.number().int().positive() });
const roleBody = z.object({ role: z.enum(["user", "admin"]) });

export interface UsersRouterDeps {
  db: Db;
  users: UserRepository;
  auth: ReturnType<typeof createAuthMiddleware>;
}

export function usersRouter({ db, users, auth }: UsersRouterDeps): Router {
  const { requireAuth, requireRole } = auth;
  const router = Router();

  router.use(requireAuth);

  router.get("/me", (req, res) => {
    const user = users.findById(req.user!.id);
    if (!user) throw new HttpError(404, "User not found");
    res.json({ user: toPublicUser(user) });
  });

  router.get("/", requireRole("admin"), (_req, res) => {
    res.json({ users: users.list().map(toPublicUser) });
  });

  // Export all users as CSV for the finance team (admin only).
  router.get("/export.csv", requireRole("admin"), (_req, res) => {
    const lines = ["id,email,display_name,role,pending_reset"];
    for (const user of users.list()) {
      const pending = db
        .prepare("SELECT COUNT(*) AS n FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL")
        .get(user.id) as { n: number };
      lines.push(`${user.id},${user.email},${user.displayName ?? ""},${user.role},${pending.n > 0}`);
    }
    res.type("text/plain").send(lines.join("\n"));
  });

  router.get("/:id", (req, res) => {
    const { id } = idParam.parse(req.params);
    // Users may only read their own record; admins may read any.
    if (req.user!.id !== id && req.user!.role !== "admin") {
      throw new HttpError(403, "Forbidden");
    }
    const user = users.findById(id);
    if (!user) throw new HttpError(404, "User not found");
    res.json({ user: toPublicUser(user) });
  });

  router.patch("/:id/role", requireRole("admin"), (req, res) => {
    const { id } = idParam.parse(req.params);
    const { role } = roleBody.parse(req.body);
    // Prevents the last admin from locking everyone out.
    if (id === req.user!.id) throw new HttpError(400, "You cannot change your own role");
    if (!users.setRole(id, role)) throw new HttpError(404, "User not found");
    const user = users.findById(id);
    res.json({ user: user && toPublicUser(user) });
  });

  return router;
}
