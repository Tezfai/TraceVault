"""FastAPI application factory with strict security headers and managed DB lifecycle."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from tracevault import __version__
from tracevault.api.routes import router as v1_router
from tracevault.config.settings import TraceVaultSettings, get_settings
from tracevault.db.session import DatabaseManager
from tracevault.gateway.cassette import CassetteStore
from tracevault.gateway.postgres_store import PostgresCassetteStore
from tracevault.runner.store import PostgresTraceStore, TraceStore


def create_app(
    *,
    settings: TraceVaultSettings | None = None,
    store: TraceStore | None = None,
    cassette_store: CassetteStore | None = None,
) -> FastAPI:
    """Create a configured TraceVault FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db_manager: DatabaseManager | None = None
        if store is not None:
            app.state.trace_store = store
            app.state.cassette_store = cassette_store
        elif resolved_settings.database_url is not None:
            db_manager = DatabaseManager(resolved_settings.database_url.get_secret_value())
            app.state.db_manager = db_manager
            app.state.trace_store = PostgresTraceStore(db_manager)
            app.state.cassette_store = cassette_store or PostgresCassetteStore(db_manager)
        else:
            app.state.trace_store = None
            app.state.cassette_store = cassette_store

        try:
            yield
        finally:
            if db_manager is not None:
                await db_manager.dispose()

    app = FastAPI(
        title="TraceVault Control Plane",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.trace_store = store
    app.state.cassette_store = cassette_store

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
    )

    @app.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(v1_router)
    return app
