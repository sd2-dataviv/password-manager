import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.responses import Response
from starlette.types import Scope

from .config import INSECURE_DEFAULT_SECRET, get_settings
from .db import engine
from .logging_config import configure_logging
from .maintenance import maintenance_loop
from .middleware import BodySizeLimitMiddleware, install_middleware
from .routers import admin, agent, auth, hosts, platform_auth, vault

settings = get_settings()
configure_logging(settings.log_level, settings.json_logs)
log = logging.getLogger("password_manager")

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if settings.secret_key == INSECURE_DEFAULT_SECRET:
        log.warning("PM_SECRET_KEY is not set; using an insecure development default.")
    # Schema is managed by Alembic (`alembic upgrade head`), not created here.
    task = asyncio.create_task(maintenance_loop(settings))
    log.info("Password manager API started (environment=%s)", settings.environment)
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="Password Manager API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.docs_enabled else None,
    openapi_url="/api/openapi.json" if settings.docs_enabled else None,
    redoc_url=None,
)

# Middleware runs outermost-last-added: host check -> body limit -> CORS -> request context.
install_middleware(app, settings)
if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )
app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)
# Loopback is always allowed so container/orchestrator health checks work.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[*settings.trusted_hosts, "127.0.0.1", "localhost"])

app.include_router(auth.router)
app.include_router(platform_auth.router)
app.include_router(vault.router)
app.include_router(hosts.router)
app.include_router(agent.router)
app.include_router(admin.router)


@app.get("/api/health", tags=["ops"])
def health() -> dict[str, str]:
    """Liveness: the process is up."""
    return {"status": "ok"}


@app.get("/api/ready", tags=["ops"])
def ready() -> dict[str, str]:
    """Readiness: the database is reachable."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        log.exception("Readiness check failed")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Database unavailable") from None
    return {"status": "ready"}


class FrontendFiles(StaticFiles):
    """Serves the built SPA: hashed assets are cached forever, index.html is always revalidated."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        if path.startswith("assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers["Cache-Control"] = "no-cache"
        return response


if settings.serve_frontend and FRONTEND_DIST.is_dir():
    app.mount("/", FrontendFiles(directory=FRONTEND_DIST, html=True), name="frontend")
