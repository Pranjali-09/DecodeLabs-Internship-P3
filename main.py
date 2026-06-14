"""Project 3 — Secure Authentication System.

Hashes passwords with Argon2id, issues stateless JWTs on login, and guards
protected routes with middleware (401 for missing/forged/expired tokens, 403
when authenticated but lacking permission).
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI

import auth
from database import Base, engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(title="P3 — Secure Authentication", version="1.0.0", lifespan=lifespan)
app.include_router(auth.router)


@app.get("/", tags=["meta"])
async def root():
    return {"status": "ok", "auth": "/auth/register, /auth/login, /auth/me, /auth/admin"}
