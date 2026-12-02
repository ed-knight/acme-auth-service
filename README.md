# acme-auth-service

A small, realistic authentication and user-management API built with **Express 5, TypeScript, SQLite and JWT**.

It exists as a **sample project for demoing [CodeRabbit](https://coderabbit.ai)**. `main` is deliberately clean and well tested,
and a set of `demo/*` branches each add a plausible feature that contains realistic, subtle flaws, so you can open
a pull request and watch CodeRabbit review it. See **[DEMO.md](DEMO.md)** for the walkthrough.

## Features

- Register / login with bcrypt-hashed passwords and short-lived JWT access tokens
- Role-based access (`user`, `admin`) checked against the database on every request
- Password reset with hashed, expiring, single-use tokens
- Login and reset rate limiting, request validation with zod, security headers via helmet

## Getting started

Requires Node 22.5+ (uses the built-in `node:sqlite`).

```bash
npm install
cp .env.example .env        # then set JWT_SECRET and REFRESH_SECRET (two different values, e.g. openssl rand -base64 48)
npm run dev
```

```bash
npm test            # vitest + supertest
npm run typecheck
```

## API

| Method | Path                           | Auth  | Description                               |
| ------ | ------------------------------ | ----- | ----------------------------------------- |
| POST   | `/auth/register`               | –     | Create an account                         |
| POST   | `/auth/login`                  | –     | Exchange credentials for an access token  |
| POST   | `/auth/password-reset/request` | –     | Email a reset token (always returns 202)  |
| POST   | `/auth/password-reset/confirm` | –     | Set a new password using a reset token    |
| GET    | `/users/me`                    | user  | Current user's profile                    |
| GET    | `/users/:id`                   | user  | Own profile, or any profile for admins    |
| GET    | `/users`                       | admin | List all users                            |
| PATCH  | `/users/:id/role`              | admin | Change a user's role                      |
| GET    | `/health`                      | –     | Liveness check                            |

## Layout

```
src/
  app.ts            wires dependencies and middleware
  config.ts         validated environment config
  db.ts             SQLite schema + transaction helper
  users.ts          user repository (parameterized SQL)
  passwords.ts      bcrypt wrapper
  tokens.ts         JWT sign / verify
  resetTokens.ts    password reset token service
  mailer.ts         mailer interface (console + in-memory)
  middleware/       auth, rate limiting, error handling
  routes/           /auth and /users
tests/              vitest + supertest
.coderabbit.yaml    review configuration for CodeRabbit
```

## License

MIT
