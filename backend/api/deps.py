"""Shared application state container and API authentication dependency."""

from __future__ import annotations

import hmac
from fastapi import Header, HTTPException, Request, status

from backend.config import Settings, get_settings
from backend.correlation.engine import CorrelationEngine
from backend.database.db import DatabaseManager
from backend.services.ai_analyst import AIAnalystService
from backend.services.assets import AssetService
from backend.services.dfir import DFIRService
from backend.services.soar import SOARService
from backend.services.threat_intel import ThreatIntelService
from collectors.linux.host_collector import LinuxHostCollector
from detection.engine import DetectionEngine


class AppState:
    """Holds initialized SentinelX subsystems wired into FastAPI app.state."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.db = DatabaseManager(self.settings.db_path)
        self.detection_engine = DetectionEngine(self.settings.sigma_dir)
        self.threat_intel = ThreatIntelService(self.db, self.settings.ti_feeds_dir)
        self.asset_service = AssetService(self.db, self.settings)
        self.correlation_engine = CorrelationEngine(
            self.db,
            self.settings,
            self.detection_engine,
            self.threat_intel,
            self.asset_service,
        )
        self.ai_analyst = AIAnalystService(self.db, self.settings)
        self.dfir_service = DFIRService(self.db, self.settings)
        self.soar_service = SOARService(
            self.db, self.settings, self.asset_service, self.dfir_service
        )
        self.linux_collector = LinuxHostCollector(self.db)

    def close(self) -> None:
        self.db.close()


def get_state(request: Request) -> AppState:
    return request.app.state.sentinelx


def verify_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    """Verify X-API-Key when required or when a key is explicitly supplied."""
    state = get_state(request)
    if x_api_key is not None:
        if not hmac.compare_digest(x_api_key, state.settings.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-API-Key credential.",
            )
        return "authenticated-analyst"
    if state.settings.allow_unauthenticated_demo:
        return "lab-demo-analyst"
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing X-API-Key header.",
    )
