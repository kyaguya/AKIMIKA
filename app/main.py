from fastapi import FastAPI
from app.core.config import settings
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.api.v1 import health


def create_app() -> FastAPI:
    is_dev = settings.env.lower() == "dev"

    app = FastAPI(
        title="Mika Local Security Core",
        docs_url="/docs" if is_dev else None,
        redoc_url="/redoc" if is_dev else None,
        openapi_url="/openapi.json" if is_dev else None,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health.router, prefix="/api/v1", tags=["Health"])

    return app


app = create_app()