"""RFC 9457 problem details for every error; no stack traces or internal detail leave the API."""

import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("cybersentinel")

_TITLES = {400: "Bad request", 401: "Not authenticated", 403: "Forbidden", 404: "Not found", 409: "Conflict",
           422: "Invalid request", 429: "Too many requests", 500: "Internal error", 503: "Unavailable"}


class Problem(HTTPException):
    def __init__(self, status: int, detail: str, *, type_: str = "about:blank", extra: dict | None = None,
                 headers: dict | None = None):
        super().__init__(status_code=status, detail=detail, headers=headers)
        self.type_ = type_
        self.extra = extra or {}


def _problem(request: Request, status: int, detail: str, type_: str = "about:blank", extra: dict | None = None,
             headers: dict | None = None) -> JSONResponse:
    body = {"type": type_, "title": _TITLES.get(status, "Error"), "status": status, "detail": detail,
            "trace_id": getattr(request.state, "trace_id", None)}
    body.update(extra or {})
    return JSONResponse(body, status_code=status, media_type="application/problem+json", headers=headers)


def install(app: FastAPI) -> None:
    @app.exception_handler(Problem)
    async def _p(request: Request, exc: Problem):
        return _problem(request, exc.status_code, str(exc.detail), exc.type_, exc.extra, exc.headers)

    @app.exception_handler(StarletteHTTPException)
    async def _h(request: Request, exc: StarletteHTTPException):
        return _problem(request, exc.status_code, str(exc.detail), headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def _v(request: Request, exc: RequestValidationError):
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()]
        return _problem(request, 422, "Request validation failed", extra={"errors": errors})

    @app.exception_handler(Exception)
    async def _e(request: Request, exc: Exception):
        log.exception("unhandled error trace_id=%s", getattr(request.state, "trace_id", None))
        return _problem(request, 500, "Unexpected error; quote the trace id to support")
