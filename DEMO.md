# Demo guide

`main` is a clean baseline. Each `demo/*` branch is one commit on top of `main` that adds a plausible feature
with realistic problems baked in. Open a pull request from a branch into `main` and CodeRabbit will review it.

## Setup (one time)

1. Install the CodeRabbit GitHub app on this repository (https://github.com/apps/coderabbitai).
2. Reviews are configured by [`.coderabbit.yaml`](.coderabbit.yaml): assertive profile, sequence diagrams,
   and security-focused path instructions for `src/**`.

## Opening a demo PR

```bash
# GitHub CLI
gh pr create --base main --head demo/user-search \
  --title "Add admin user search endpoint" \
  --body "Adds GET /users/search so admins can find accounts by email or name."
```

Or push the branch and use the "Compare & pull request" button. Titles and descriptions to use are below.

## The branches

| Branch | PR title | What a good review should catch |
| --- | --- | --- |
| `demo/user-search` | Add admin user search endpoint | **SQL injection** from string-built SQL; `SELECT *` leaks `password_hash` in the response; unbounded results (no `LIMIT`); no tests |
| `demo/profile-update` | Let users update their profile | **Missing ownership check** (any user can edit any user); **mass assignment** lets a caller set `role` to `admin`; column names built from request keys (SQL injection); no tests |
| `demo/refresh-tokens` | Add refresh tokens and "remember me" | Hardcoded fallback secret; `jwt.decode` used where `jwt.verify` is required (forgeable tokens); 30-day access token; token written to logs; no revocation; no tests |
| `demo/reset-v2` | Simplify password reset | `Math.random` for a security token; token stored in plaintext; no expiry and no single-use; reset endpoint reveals whether an email exists; **tests deleted** to make the change pass |
| `demo/user-export` | Add CSV export of users | **CSV/formula injection** via display name; no quoting of commas or quotes; **N+1 queries**; whole table loaded into memory; wrong `Content-Type`; no tests |
| `demo/change-password` | Add change-password endpoint | A *good* PR: validated, rate limited, tested. Shows CodeRabbit giving a summary and walkthrough and only minor suggestions, not noise |

## Suggested demo flow (about 10 minutes)

1. Show `main`: small, tested, readable. Point out `.coderabbit.yaml`.
2. Open `demo/user-search` first. It's the quickest crowd-pleaser: the review calls out the injection and the leaked hash with a suggested fix you can apply with one click.
3. Open `demo/profile-update` and reply to a CodeRabbit comment in the PR (`@coderabbitai why is this exploitable?`) to show the chat.
4. Open `demo/reset-v2` to show it noticing deleted tests, not just the code.
5. Open `demo/change-password` last, to show it's not just a noise machine.

Useful commands to try in any PR conversation: `@coderabbitai review`, `@coderabbitai summary`,
`@coderabbitai generate unit tests`, `@coderabbitai resolve`.

## Resetting

PRs can be closed without merging and reopened as often as you like; `main` never needs to change.
