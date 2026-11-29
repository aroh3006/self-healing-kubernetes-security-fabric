"""Application factory."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api.v1 import core_routes, ops_routes
from .core.config import Settings, get_settings, validate_environment
from .core.errors import install_error_handlers
from .core.logging import configure_logging, get_logger
from .core.security import RateLimitMiddleware
from .services.platform import Platform


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    warnings = validate_environment(settings)
    log = get_logger("main")
    app = FastAPI(title="Self-Healing Kubernetes Security Fabric", version=core_routes.VERSION,
                  description="Autonomous Kubernetes defense platform. Defaults to simulation mode.")
    app.state.settings = settings
    app.state.platform = Platform(settings)
    install_error_handlers(app)
    app.add_middleware(RateLimitMiddleware, per_minute=settings.rate_limit_per_minute)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"])
    app.include_router(core_routes.router, prefix="/api/v1")
    app.include_router(ops_routes.router, prefix="/api/v1")
    for w in warnings:
        log.warning(w)
    log.info("started", extra={"ctx": {"mode": settings.mode, "clusters": list(app.state.platform.clusters)}})
    return app


def get_app() -> FastAPI:
    return create_app()


app = None  # created lazily by `uvicorn app.main:get_app --factory`
