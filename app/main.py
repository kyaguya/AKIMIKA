from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from app.core.api.v1 import approvals, auth, chat, health, memory
from app.core.api.v1 import tracker as tracker_api
from app.core.api.v1 import voice as voice_api
from app.core.api.v1 import discord_bot as discord_api
from app.core.api.v1 import whatsapp as whatsapp_api
from app.core.config import _is_test_runtime, settings
from app.core.discord_channel import start_discord_bot, stop_discord_bot
from app.core.host_guard import host_guard
from app.core.memory import purge_expired_memories
from app.core.rate_limit import purge_old_login_attempts
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.session import purge_expired_sessions
from app.core.transport_guard import TransportSecurityMiddleware
from app.db.connection import connect_db, init_db
from app.core.api.v1.SOC import router as soc_api
from app.SOC.auditor import run_runtime_self_audit
from app.SOC.responder import soc_responder

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def get_server_runtime_config() -> dict[str, object]:
    """Konfigurasi runtime ASGI terikat ke Settings untuk host binding & slow-connection timeout."""
    return {
        "host": settings.host,
        "port": settings.port,
        "timeout_keep_alive": 5,
        "timeout_graceful_shutdown": 10,
        "limit_concurrency": 64,
    }

def create_app(*, skip_init_db: bool = False) -> FastAPI:
    if not skip_init_db:
        init_db()

    docs_url = "/docs" if settings.env == "dev" else None
    redoc_url = "/redoc" if settings.env == "dev" else None

    app = FastAPI(
        debug=settings.debug,
        docs_url=docs_url,
        redoc_url=redoc_url,
        lifespan=lifespan,
        dependencies=[Depends(host_guard)],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Terjadi kesalahan internal pada server."},
        )

    @app.middleware("http")
    async def soc_containment_middleware(request: Request, call_next):
        actor_id = request.headers.get("X-Session-Id") or (
            request.client.host if request.client else "anonymous"
        )
        if soc_responder.is_actor_quarantined(actor_id) and not request.url.path.startswith("/api/v1/soc"):
            return JSONResponse(
                status_code=429,
                content={"detail": "Sesi atau sumber permintaan sedang dikarantina sementara oleh Mika SOC."},
            )
        return await call_next(request)

    if settings.cors_origins:
        normalized_origins = [o.strip() for o in settings.cors_origins if o.strip()]
        if "*" in normalized_origins:
            raise ValueError("Wildcard '*' dilarang pada cors_origins.")
        app.add_middleware(
            CORSMiddleware,
            allow_origins=normalized_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    app.add_middleware(TransportSecurityMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(memory.router, prefix="/api/v1")
    app.include_router(approvals.router, prefix="/api/v1")
    app.include_router(chat.router, prefix="/api/v1")
    app.include_router(tracker_api.router, prefix="/api/v1")
    app.include_router(voice_api.router, prefix="/api/v1")
    app.include_router(whatsapp_api.router, prefix="/api/v1")
    app.include_router(discord_api.router, prefix="/api/v1")
    app.include_router(soc_api.router, prefix="/api/v1")

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC_DIR / "index.html")

    return app

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    conn = connect_db()
    try:
        purge_expired_memories(conn)
        purge_expired_sessions(conn)
        purge_old_login_attempts(conn)
    finally:
        conn.close()
    if not _is_test_runtime():
        await start_discord_bot()
    yield
    if not _is_test_runtime():
        await stop_discord_bot()


def create_app(*, skip_init_db: bool = False) -> FastAPI:
    if not skip_init_db:
        init_db()

    docs_url = "/docs" if settings.env == "dev" else None
    redoc_url = "/redoc" if settings.env == "dev" else None

    app = FastAPI(
        debug=settings.debug,
        docs_url=docs_url,
        redoc_url=redoc_url,
        lifespan=lifespan,
        dependencies=[Depends(host_guard)],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Terjadi kesalahan internal pada server."},
        )

    if settings.cors_origins:
        normalized_origins = [o.strip() for o in settings.cors_origins if o.strip()]
        if "*" in normalized_origins:
            raise ValueError("Wildcard '*' dilarang pada cors_origins.")
        app.add_middleware(
            CORSMiddleware,
            allow_origins=normalized_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Content-Type", "X-CSRF-Token"],
        )

    app.add_middleware(TransportSecurityMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(memory.router, prefix="/api/v1")
    app.include_router(approvals.router, prefix="/api/v1")
    app.include_router(chat.router, prefix="/api/v1")
    app.include_router(tracker_api.router, prefix="/api/v1")
    app.include_router(voice_api.router, prefix="/api/v1")
    app.include_router(whatsapp_api.router, prefix="/api/v1")
    app.include_router(discord_api.router, prefix="/api/v1")

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC_DIR / "index.html")

    return app




app = create_app()




