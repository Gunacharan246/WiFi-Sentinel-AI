"""FastAPI application entrypoint for WiFi Sentinel AI."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import init_db
from app.routes.analysis import router as analysis_router
from app.routes.auth import router as auth_router
from app.routes.profile import router as profile_router
from app.routes.reports import router as reports_router
from app.routes.scans import router as scans_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app(init_database: bool = True) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def app_lifespan(_app: FastAPI):
        if init_database:
            init_db()
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url="/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=app_lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def safe_unhandled_exception(_request: Request, _exc: Exception):
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    @app.get("/health", tags=["Health"])
    def health():
        return {"status": "ok", "service": settings.app_name, "version": settings.app_version}

    app.include_router(auth_router)
    app.include_router(profile_router)
    app.include_router(analysis_router)
    app.include_router(scans_router)
    app.include_router(reports_router)
    return app


app = create_app()
