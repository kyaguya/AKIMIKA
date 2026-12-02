import sqlite3
from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.core.api.v1 import approvals, auth, health, memory
from app.core.config import settings
from app.core.memory import purge_expired_memories
from app.core.rate_limit import purge_old_login_attempts
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.session import purge_expired_sessions
from app.db.connection import DB_PATH, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        purge_expired_memories(conn)
        purge_expired_sessions(conn)
        purge_old_login_attempts(conn)
    yield


def create_app() -> FastAPI:
    init_db()

    docs_url = "/docs" if settings.env == "dev" else None
    redoc_url = "/redoc" if settings.env == "dev" else None

    app = FastAPI(docs_url=docs_url, redoc_url=redoc_url, lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(memory.router, prefix="/api/v1")
    app.include_router(approvals.router, prefix="/api/v1")
    return app


app = create_app()