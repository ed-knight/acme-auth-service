import type { RequestHandler } from "express";
import { HttpError } from "./errors.js";

interface Options {
  windowMs: number;
  max: number;
}

/** Fixed-window, in-memory limiter keyed by client IP. Use a shared store (e.g. Redis) when running multiple instances. */
export function createRateLimiter({ windowMs, max }: Options): RequestHandler {
  const hits = new Map<string, { count: number; resetAt: number }>();

  return (req, res, next) => {
    const now = Date.now();

    // Keep memory bounded: sweep expired windows once the map gets large.
    if (hits.size > 10_000) {
      for (const [key, entry] of hits) {
        if (entry.resetAt <= now) hits.delete(key);
      }
    }

    const key = req.ip ?? "unknown";
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }

    entry.count += 1;
    if (entry.count > max) {
      res.setHeader("Retry-After", String(Math.ceil((entry.resetAt - now) / 1000)));
      throw new HttpError(429, "Too many requests, please try again later");
    }
    next();
  };
}
