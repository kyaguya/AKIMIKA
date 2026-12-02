from fastapi import FastAPI
from app.core.api.v1 import auth, health
from app.core.config import settings
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.connection import init_db


def create_app() -> FastAPI:
    init_db()  # Pastikan tabel SQLite selalu siap saat app start

    docs_url = "/docs" if settings.env == "dev" else None
    redoc_url = "/redoc" if settings.env == "dev" else None

    app = FastAPI(docs_url=docs_url, redoc_url=redoc_url)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(auth.router, prefix="/api/v1")
    return app


app = create_app()