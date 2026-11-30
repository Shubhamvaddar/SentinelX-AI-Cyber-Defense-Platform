"""SentinelX FastAPI Application Entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.api.deps import AppState
from backend.api.routes_ai import router as ai_router
from backend.api.routes_alerts import router as alerts_router
from backend.api.routes_assets import router as assets_router
from backend.api.routes_dfir import router as dfir_router
from backend.api.routes_events import router as events_router
from backend.api.routes_incidents import router as incidents_router
from backend.api.routes_intel import router as intel_router
from backend.api.routes_mitre import router as mitre_router
from backend.api.routes_soar import router as soar_router
from backend.api.routes_system import router as system_router
from backend.config import Settings, get_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a SentinelX FastAPI application instance."""
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.sentinelx = AppState(cfg)
        try:
            yield
        finally:
            app.state.sentinelx.close()

    app = FastAPI(
        title="SentinelX — AI-Assisted Cyber Defense & SIEM Platform",
        version="1.0.0",
        description="Self-hosted SIEM, Correlation Engine, Threat Intelligence, Evidence-Grounded AI Analyst, SOAR, and DFIR Platform.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    for router in (
        system_router,
        events_router,
        alerts_router,
        incidents_router,
        assets_router,
        intel_router,
        ai_router,
        soar_router,
        dfir_router,
        mitre_router,
    ):
        app.include_router(router)

    dist_dir = Path(cfg.project_root) / "frontend" / "dist"
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        dist_resolved = dist_dir.resolve()

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            from fastapi import HTTPException

            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found.")
            candidate = (dist_resolved / full_path).resolve()
            if full_path and candidate.is_relative_to(dist_resolved) and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(dist_resolved / "index.html"))

    return app


app = create_app()
