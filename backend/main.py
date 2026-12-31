"""PulseOps AI FastAPI entrypoint with security headers, request IDs, rate limiting, and background scheduler."""

from __future__ import annotations

import asyncio
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Ensure `app` package resolves when launched from repo root or backend/.
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes import router as api_router  # noqa: E402
from app.core.cache import cache_service  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.logging import configure_logging, get_logger, request_id_var  # noqa: E402
from app.db.database import SessionLocal, init_db  # noqa: E402
from app.services.simulator import seed_initial_data  # noqa: E402
from app.workers.scheduler import run_monitor_loop  # noqa: E402

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(debug=settings.debug)
    init_db()
    with SessionLocal() as db:
        seed_result = seed_initial_data(db)
        logger.info(f"Startup seed check: {seed_result}")

    stop_event = asyncio.Event()
    worker_task = None
    if settings.background_monitor_enabled:
        worker_task = asyncio.create_task(run_monitor_loop(stop_event))
        logger.info("Background monitoring scheduler started")

    yield

    stop_event.set()
    if worker_task is not None:
        worker_task.cancel()
        try:
            await worker_task
        except asyncio.CancelledError:
            pass
    logger.info("PulseOps AI shutdown complete")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="PulseOps AI",
        description="AI-Powered API Security, Observability & Autonomous Threat Intelligence Platform",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    )

    @app.middleware("http")
    async def security_and_correlation_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or f"po_{uuid.uuid4().hex[:12]}"
        token = request_id_var.set(req_id)

        client_ip = request.client.host if request.client else "unknown"
        if request.url.path != f"{settings.api_prefix}/health":
            allowed, remaining = cache_service.check_rate_limit(
                f"ip:{client_ip}",
                limit=settings.rate_limit_requests,
                window_seconds=settings.rate_limit_window_seconds,
            )
            if not allowed:
                request_id_var.reset(token)
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Slow down requests."},
                    headers={"Retry-After": str(settings.rate_limit_window_seconds), "X-Request-ID": req_id},
                )
        else:
            remaining = settings.rate_limit_requests

        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    app.include_router(api_router, prefix=settings.api_prefix)

    @app.get("/", tags=["System"])
    def root():
        return {
            "service": "PulseOps AI",
            "tagline": "Monitor. Protect. Detect. Investigate. Respond.",
            "docs": "/docs",
            "api_prefix": settings.api_prefix,
        }

    return app


app = create_app()
