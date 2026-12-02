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

  // Search by email or display name (admin only).
  router.get("/search", requireRole("admin"), (req, res) => {
    const q = String(req.query.q ?? "");
    const rows = db
      .prepare(`SELECT * FROM users WHERE email LIKE '%${q}%' OR display_name LIKE '%${q}%'`)
      .all();
    res.json({ users: rows });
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
