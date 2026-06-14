# Project 3 — Secure Authentication System

Protect API routes using modern security standards: hash passwords, issue
stateless JSON Web Tokens on login, and gate protected routes behind middleware.
A Zero-Trust approach — every request is verified, every time.

## Goal

Secure the application's perimeter through cryptographic logic.

## Key ideas

- **Hash, never store plain text** — passwords are hashed with **Argon2id**
  (OWASP params: 64 MB memory, 3 iterations, 1 thread). Hashing is one-way.
- **Salts + work factor** — Argon2id is memory-hard, defeating GPU brute force.
- **Stateless auth with JWT** — login verifies once and issues a signed token
  (header.payload.signature). Subsequent requests just present the token.
- **The bouncer (middleware)** — a guard inspects the
  `Authorization: Bearer <token>` header before the route handler runs.
- **401 vs 403** — `401` = "I don't know who you are" (missing/forged/expired
  token); `403` = "I know you, but you lack permission".
- **Secrets in `.env`** — the signing secret is gitignored, never committed.

## Endpoints

| Method | Path             | Auth        | Result            |
| ------ | ---------------- | ----------- | ----------------- |
| POST   | `/auth/register` | public      | 201 / 409         |
| POST   | `/auth/login`    | public      | 200 (token) / 401 |
| GET    | `/auth/me`       | Bearer JWT  | 200 / 401         |
| GET    | `/auth/admin`    | Bearer JWT + admin | 200 / 401 / 403 |

## Run

Needs PostgreSQL (see Docker one-liner in Project 2's README).

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # set a strong JWT_SECRET
uvicorn main:app --reload
```

Docs at <http://localhost:8000/docs>.

## Auth flow test

```bash
# Register
curl -X POST localhost:8000/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email": "user@tech.com", "age": 24, "password": "supersecret"}'

# Login -> grab access_token
TOKEN=$(curl -s -X POST localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "user@tech.com", "password": "supersecret"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# Protected route with token -> 200
curl localhost:8000/auth/me -H "Authorization: Bearer $TOKEN"

# Protected route without token -> 401
curl -i localhost:8000/auth/me
```

> An admin-only user can be created by setting `is_admin = true` directly in the
> database; `/auth/admin` returns `403` for non-admin tokens.
