"""Domain errors and HTTP error handlers."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .logging import get_logger

log = get_logger("errors")


class FabricError(Exception):
    status_code = 400
    code = "fabric_error"

    def __init__(self, message: str, **details):
        super().__init__(message)
        self.message = message
        self.details = details


class NotFound(FabricError):
    status_code = 404
    code = "not_found"


class Conflict(FabricError):
    status_code = 409
    code = "conflict"


class SafetyViolation(FabricError):
    status_code = 403
    code = "safety_violation"


class AdmissionDenied(FabricError):
    status_code = 422
    code = "admission_denied"


class PreconditionFailed(FabricError):
    status_code = 412
    code = "precondition_failed"


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(FabricError)
    async def _fabric(_: Request, exc: FabricError):
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}},
        )

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        log.exception("unhandled error")
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "internal_error", "message": "internal server error", "details": {}}},
        )
