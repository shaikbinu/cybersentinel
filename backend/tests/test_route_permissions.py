"""Deny by default: every /api/v1 route must declare a permission, a login stage, or be on the public list."""

from fastapi.routing import APIRoute

from cybersentinel.main import create_app

PUBLIC = {("POST", "/api/v1/auth/login"), ("GET", "/api/v1/health")}
SESSION_ONLY = {("GET", "/api/v1/auth/me"), ("POST", "/api/v1/auth/logout")}


def _guards(dependant) -> list:
    found = []
    for d in dependant.dependencies:
        if hasattr(d.call, "permissions") or hasattr(d.call, "stages"):
            found.append(d.call)
        found += _guards(d)
    return found


def test_every_route_is_guarded():
    app = create_app()
    unguarded = []
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/api/v1"):
            continue
        for method in route.methods:
            key = (method, route.path)
            if key in PUBLIC or key in SESSION_ONLY:
                continue
            if not _guards(route.dependant):
                unguarded.append(key)
    assert unguarded == []
