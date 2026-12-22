"""Application factory: /api/v1 routers, problem-detail errors, request ids, CSRF guard."""

import logging
import re
import uuid

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse

from . import __version__, errors
from .routers import (
    ad,
    admin,
    ai,
    alerts,
    attacksurface,
    auth,
    backup,
    cloud,
    compliance,
    darkweb,
    emailsec,
    endpoints,
    hunting,
    identity,
    incidents,
    integrations,
    intel,
    network,
    paloalto,
    reports,
    response,
    settings,
    switches,
    system,
    validation,
    vulnerabilities,
)

API_PREFIX = "/api/v1"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_TRACE_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
CSRF_HEADER = "x-cs-request"


def create_app() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    app = FastAPI(
        title="Cyber Sentinel API",
        version=__version__,
        docs_url=f"{API_PREFIX}/docs",
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json",
    )
    errors.install(app)

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        request.state.trace_id = incoming if _TRACE_RE.match(incoming) else uuid.uuid4().hex
        # CSRF: SameSite=Strict cookies plus a custom header that a cross-site form cannot set.
        if request.method not in _SAFE_METHODS and request.url.path.startswith(API_PREFIX):
            if request.headers.get(CSRF_HEADER) != "1":
                return JSONResponse(
                    {"type": "about:blank", "title": "Forbidden", "status": 403,
                     "detail": f"Missing {CSRF_HEADER} header", "trace_id": request.state.trace_id},
                    status_code=403, media_type="application/problem+json")
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.trace_id
        response.headers["Cache-Control"] = "no-store"
        return response

    api = APIRouter(prefix=API_PREFIX)
    api.include_router(system.router)
    api.include_router(auth.router)
    api.include_router(admin.router)
    api.include_router(alerts.router)
    api.include_router(incidents.router)
    api.include_router(intel.router)
    api.include_router(ai.router)
    api.include_router(integrations.router)
    api.include_router(ad.router)
    api.include_router(network.router)
    api.include_router(identity.router)
    api.include_router(endpoints.router)
    api.include_router(vulnerabilities.router)
    api.include_router(darkweb.router)
    api.include_router(emailsec.router)
    api.include_router(hunting.router)
    api.include_router(settings.router)
    api.include_router(compliance.router)
    api.include_router(attacksurface.router)
    api.include_router(validation.router)
    api.include_router(paloalto.router)
    api.include_router(switches.router)
    api.include_router(cloud.router)
    api.include_router(backup.router)
    api.include_router(response.router)
    api.include_router(reports.router)
    app.include_router(api)
    return app
