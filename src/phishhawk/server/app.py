"""The web application: services, security headers, error pages, routes."""

from __future__ import annotations

import json
import shutil
from html import escape
from importlib.resources import files
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select, text
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import cookie_parser
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from .. import __version__
from ..report.common import printable
from . import appsettings, auth
from .auth import LoginThrottle, SignupThrottle
from .bodylimit import BATCH_FACTOR, MB, BodyLimit
from .config import ServerSettings, load_settings
from .crypto import Box
from .db import make_engine, make_sessionmaker, transaction
from .deps import COOKIE
from .frontend import PUBLIC_PAGES, PUBLIC_READS, Frontend
from .models import Job
from .processing import Services
from .security import APP_CSP, BASE_HEADERS, HSTS
from .store import BlobStore


def build_services(settings: ServerSettings) -> Services:
    """Refuses to start without a valid encryption key (fail closed)."""
    box = Box.from_b64(settings.encryption_key.get_secret_value())
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return Services(settings, make_sessionmaker(make_engine(settings.db_url)), box,
                    BlobStore(settings.data_dir / "blobs", box))


def create_app(settings: ServerSettings | None = None, services: Services | None = None) -> FastAPI:
    services = services or build_services(settings or load_settings())
    app = FastAPI(title="PhishHawk", version=__version__, docs_url=None, redoc_url=None)
    app.state.services = services
    app.state.throttle = LoginThrottle()
    app.state.signups = SignupThrottle()
    app.state.recoveries = SignupThrottle(per_hour=5)  # reset requests from one address
    templates = Jinja2Templates(directory=str(files("phishhawk.server") / "templates"))
    templates.env.filters["printable"] = lambda value: printable(str(value)) if value is not None else ""
    app.state.templates = templates

    def upload_limit() -> int:
        with transaction(services.sessions) as db:
            return BATCH_FACTOR * appsettings.limit(db, services.settings, "max_upload_mb") * MB

    def logged_in(headers: dict[bytes, bytes]) -> bool:
        """A valid API token or session cookie, checked before a large body is read."""
        sent = headers.get(b"authorization", b"").decode("latin-1")
        cookie = cookie_parser(headers.get(b"cookie", b"").decode("latin-1")).get(COOKIE, "")
        settings = services.settings
        with transaction(services.sessions) as db:
            if sent[:7].lower() == "bearer ":
                return auth.find_token(db, sent[7:].strip()) is not None
            return bool(cookie) and auth.find_session(db, cookie, settings.secret_key.get_secret_value(),
                                                      settings.session_idle_minutes) is not None

    app.add_middleware(BodyLimit, limit=upload_limit, logged_in=logged_in)  # innermost: refusals get the headers

    @app.middleware("http")
    async def same_site_only(request: Request, call_next: Any) -> Response:
        """A browser marks a request another site started (Sec-Fetch-Site: cross-site). None may change
        anything, a login included: another site could sign the analyst into an account of its own and read
        what they submit. Session cookies are SameSite=Strict as well; API clients send no such header."""
        if request.method not in SAFE and request.headers.get("sec-fetch-site") == "cross-site":
            detail = "a request another site started is refused"
            if request.url.path.startswith("/api/"):
                return JSONResponse({"error": "forbidden", "detail": detail}, status_code=403)
            return PlainTextResponse(detail[0].upper() + detail[1:] + ".", status_code=403)
        response: Response = await call_next(request)
        return response

    @app.middleware("http")
    async def https_only(request: Request, call_next: Any) -> Response:
        """With Secure cookies on, a browser that reaches the server over plain HTTP, and not through a
        proxy, is sent to HTTPS; a proxy redirects its own HTTP port. Browsers accept Secure cookies over
        HTTP on this machine's own names, so those stay, as does the health check."""
        host = request.url.hostname or ""
        if (services.settings.cookie_secure and request.url.scheme == "http" and request.url.path != "/healthz"
                and "x-forwarded-proto" not in request.headers
                and host not in LOCAL_NAMES and not host.endswith(".localhost")):
            return RedirectResponse(str(request.url.replace(scheme="https")), status_code=308)
        response: Response = await call_next(request)
        return response

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", APP_CSP)
        for name, value in BASE_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        if request.url.path.startswith("/api/"):
            body = {"error": _code(exc.status_code), "detail": exc.detail}
            return JSONResponse(body, status_code=exc.status_code, headers=exc.headers)
        if exc.status_code == 401:
            return RedirectResponse("/login", status_code=303)
        context = {"status": exc.status_code, "detail": exc.detail, "actor": None}
        return templates.TemplateResponse(request, "error.html", context, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> Response:
        return JSONResponse({"error": "invalid", "detail": "the request is not valid"}, status_code=422)

    def listed() -> str:
        """The public address search engines are given, when the owner lets them in; "" otherwise."""
        settings = services.settings
        return settings.public_url.rstrip("/") if settings.index_public_pages and settings.frontend_dir else ""

    @app.api_route("/robots.txt", methods=["GET", "HEAD"], include_in_schema=False)
    def robots() -> PlainTextResponse:
        """Nothing, unless the owner lets search engines list the frontend's public pages (the server's own
        address among them) and the files and answers those pages need."""
        allowed = ""
        if services.settings.index_public_pages and services.settings.frontend_dir:
            allowed = "Allow: /$\n" + "".join("Allow: /app/%s$\n" % page for page in PUBLIC_PAGES)
            allowed += "Allow: /app/assets/\nAllow: /app/brand/\n"
            allowed += "".join("Allow: /api/v1/%s$\n" % read for read in PUBLIC_READS)
        sitemap = ""
        if listed():  # search engines obey robots.txt when they fetch the sitemap as well
            allowed += "Allow: /sitemap.xml$\n"
            sitemap = "Sitemap: %s/sitemap.xml\n" % listed()
        return PlainTextResponse("User-agent: *\n" + allowed + "Disallow: /\n" + sitemap)

    @app.api_route("/sitemap.xml", methods=["GET", "HEAD"], include_in_schema=False)
    def sitemap() -> Response:
        """The public pages, once search engines may list them and the public address is known. The product
        page is listed at the server's own address, where /app/about points."""
        base = listed()
        if not base:
            raise HTTPException(404)
        urls = "".join("  <url><loc>%s</loc></url>\n" % escape(base + path)
                       for path in ("/", "/app/privacy", "/app/help"))
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n%s</urlset>\n' % urls)
        return Response(body, media_type="application/xml", headers={"Cache-Control": "public, max-age=3600"})

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        with transaction(services.sessions) as db:
            db.execute(text("SELECT 1"))
            queued = db.scalar(select(func.count()).select_from(Job).where(Job.status == "queued")) or 0
            beat = db.scalar(select(func.max(Job.heartbeat_at)))
        disk = shutil.disk_usage(services.settings.data_dir)
        return {"status": "ok", "version": __version__, "queue": queued,
                "last_heartbeat": beat.isoformat() if beat else None, "disk_free_mb": disk.free // (1024 * 1024)}

    # uptime monitors often ask with HEAD; one operation in the API document is enough
    app.add_api_route("/healthz", healthz, methods=["HEAD"], include_in_schema=False)

    from .routes import accounts, api, feedback, pages

    frontend = None
    if services.settings.frontend_dir:
        frontend = Frontend(services.settings.frontend_dir, indexed=lambda: services.settings.index_public_pages,
                            public_url=lambda: services.settings.public_url)

        @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
        def open_frontend(request: Request) -> Response:
            """With a frontend of its own, the server's address opens it; the built-in pages stay at /login,
            /queue and the rest, as the backup and admin interface. When search engines may list the public
            pages, a visitor without a session gets the product page here, so the address itself is listed."""
            if not services.settings.index_public_pages:
                return RedirectResponse("/app/", status_code=307)
            assert frontend is not None
            response: Response = (RedirectResponse("/app/", status_code=307) if COOKIE in request.cookies
                                  else frontend.public_page(""))
            response.headers["Vary"] = "Cookie"
            return response

    app.include_router(api.router)
    app.include_router(accounts.router)
    app.include_router(feedback.router)
    app.include_router(pages.router)
    # files only: they hold no secret, so compressing them cannot leak one (BREACH); API answers stay as they are
    static = StaticFiles(directory=str(files("phishhawk.server") / "static"))
    app.mount("/static", GZipMiddleware(static, minimum_size=1024), name="static")
    if frontend is not None:
        app.mount("/app", GZipMiddleware(frontend, minimum_size=1024), name="frontend")
    # outermost: the scheme and the client's address come from a trusted reverse proxy's X-Forwarded-* headers
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=services.settings.trusted_proxies)
    return app


def _mark_uploads_binary(node: Any) -> None:
    """FastAPI 0.165.1 began writing "format": "binary" beside contentMediaType on uploads; earlier releases,
    which Python 3.10 still installs, did not. Every upload carries it, whichever release wrote the document."""
    if isinstance(node, dict):
        if node.get("type") == "string" and node.get("contentMediaType") == "application/octet-stream":
            node["format"] = "binary"
        for value in node.values():
            _mark_uploads_binary(value)
    elif isinstance(node, list):
        for value in node:
            _mark_uploads_binary(value)


def openapi_json(app: FastAPI) -> str:
    """The API description as docs/api/openapi.json holds it: versioned as
    the API (v1), not the release, so a version bump alone does not change
    the contract; uploads are marked binary whatever FastAPI release wrote it."""
    document = app.openapi()
    document["info"]["version"] = "v1"
    _mark_uploads_binary(document)
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


LOCAL_NAMES = ("localhost", "127.0.0.1", "::1", "[::1]")
SAFE = ("GET", "HEAD", "OPTIONS")
ERROR_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict",
               410: "gone", 413: "too_large", 415: "unsupported", 422: "invalid", 429: "throttled"}


def _code(status: int) -> str:
    return ERROR_CODES.get(status, "error")


def html_response(request: Request, template: str, context: dict[str, Any], status: int = 200) -> HTMLResponse:
    templates: Jinja2Templates = request.app.state.templates
    return templates.TemplateResponse(request, template, context, status_code=status)
