"""API key authentication, role based access control and rate limiting."""
from __future__ import annotations

import hmac
import time
from collections import defaultdict

from fastapi import Depends, HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

ROLE_LEVEL = {"viewer": 1, "analyst": 2, "admin": 3}


def _role_for_key(settings, key: str | None) -> str | None:
    if not key:
        return None
    for known, role in settings.api_keys.items():
        if hmac.compare_digest(known.encode(), key.encode()):
            return role
    return None


def current_role(request: Request) -> str:
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return "admin"
    key = request.headers.get("x-api-key") or request.query_params.get("api_key")
    role = _role_for_key(settings, key)
    if role is None:
        raise HTTPException(status_code=401, detail="missing or invalid API key")
    return role


def require_role(minimum: str):
    def dep(role: str = Depends(current_role)) -> str:
        if ROLE_LEVEL[role] < ROLE_LEVEL[minimum]:
            raise HTTPException(status_code=403, detail=f"requires role {minimum}")
        return role

    return dep


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Per client fixed window limiter. Health and stream endpoints are exempt."""

    def __init__(self, app, per_minute: int):
        super().__init__(app)
        self.per_minute = per_minute
        self.hits: dict[str, list[float]] = defaultdict(list)

    async def dispatch(self, request, call_next):
        path = request.url.path
        if path.endswith("/health") or path.endswith("/stream") or self.per_minute <= 0:
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = [t for t in self.hits[client] if now - t < 60]
        if len(window) >= self.per_minute:
            self.hits[client] = window
            return JSONResponse({"error": {"code": "rate_limited", "message": "too many requests", "details": {}}}, status_code=429)
        window.append(now)
        self.hits[client] = window
        return await call_next(request)
